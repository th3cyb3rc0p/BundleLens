package bundlelens;

import java.io.*;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.zip.*;
import org.jsoup.nodes.Element;
import org.jsoup.parser.Parser;

/** The only input is a response already present in Burp. No network or JavaScript runtime. */
final class Analyzer {
    static final int MIB=1024*1024, MAX_INPUT=2*MIB, MAX_SCRIPT=4*MIB, MAX_HTML=512*1024;
    static final int MAX_TAGS=48;
    static final Set<String> JS=Set.of("text/javascript","application/javascript","application/ecmascript",
            "text/ecmascript","application/x-javascript","text/jscript");
    final Markers markers=new Markers();
    private final byte[] salt=new byte[32];
    private final Predicate<String> scope;
    Analyzer(Predicate<String> scope) { this.scope=scope; new SecureRandom().nextBytes(salt); }

    enum Kind { SCRIPT, HTML, MAP, JSON }
    record Input(URI uri, Kind kind, byte[] data, String encoding, String cache, String mapHeader,
                 boolean nosniff, String charset, Instant seen) {}
    record Location(String id,String label,String origin) {}
    record Capture(Location loc, Script script, Page page, MapSummary map, JsonShape shape, List<Markers.Hit> hits) {}
    record Script(Instant seen, int size, int wireSize, int lines, String coding, String cache, boolean nosniff,
                  Map<Integer,String> digests, Map<String,String> versions, MapLink map) {
        String sha(){ return digests.get(256); }
        String signature(){ return "sha384-"+digests.get(384); }
    }
    record Page(List<Tag> tags,int inline,int excluded,boolean limited) {}
    record Tag(Location target,boolean crossOrigin,Integrity integrity) {}
    record MapLink(String kind,String key,MapSummary inline) {}
    record Integrity(String status,int bits,Set<String> candidates) {
        boolean matches(Script s){return bits!=0 && candidates.contains(s.digests().get(bits));}
    }

    static Kind kind(URI uri,String mime) {
        int delimiter=mime.indexOf(';');
        String t=(delimiter<0?mime:mime.substring(0,delimiter)).strip().toLowerCase(Locale.ROOT);
        if(JS.contains(t)) return Kind.SCRIPT;
        if(t.equals("text/html")) return Kind.HTML;
        if(t.equals("application/source-map+json") || (uri.getPath().toLowerCase(Locale.ROOT).endsWith(".map")
                && Set.of("application/json","text/plain","application/octet-stream","text/json","").contains(t))) return Kind.MAP;
        if(t.equals("application/json") || t.equals("application/manifest+json") || t.equals("text/json"))
            return Kind.JSON;
        return null;
    }

    static URI web(String value) {
        if (value==null || value.length()>4096) throw new IllegalArgumentException();
        int fragment=value.indexOf('#');
        URI u=URI.create(fragment<0?value:value.substring(0,fragment));
        if(u.getHost()==null || u.getRawUserInfo()!=null || u.getHost().contains("%") ||
                u.getPort()>65535 || u.getPort()==0 || !Set.of("http","https").contains(u.getScheme().toLowerCase(Locale.ROOT)))
            throw new IllegalArgumentException();
        return u;
    }
    static String origin(URI u) {
        String scheme=u.getScheme().toLowerCase(Locale.ROOT);
        int port=u.getPort();
        return scheme+"://"+u.getHost().toLowerCase(Locale.ROOT)
                +(port==-1 || port==(scheme.equals("https")?443:80) ? "" : ":"+port);
    }
    Location where(URI u) {
        String root=origin(u), path=u.getRawPath().isEmpty()?"/":u.getRawPath();
        String file=path.substring(path.lastIndexOf('/')+1);
        if(!file.matches("[a-zA-Z0-9_.~-]{1,72}") || file.matches(".*[a-zA-Z0-9_-]{28,}.*"))
            file=path.equals("/")?"":"[masked]";
        String canonical=root+path+(u.getRawQuery()==null?"":"?"+u.getRawQuery());
        MessageDigest hash=digest(256);
        hash.update(salt);
        String id=HexFormat.of().formatHex(hash.digest(canonical.getBytes(StandardCharsets.UTF_8)));
        String label=root+(path.lastIndexOf('/')>0?"/…/":"/")+file+(u.getRawQuery()==null?"":" [?]")+"  ·  "+id.substring(0,7);
        return new Location(id,label,root);
    }
    static MessageDigest digest(int bits) {
        try {return MessageDigest.getInstance("SHA-"+bits);}
        catch(NoSuchAlgorithmException ex){throw new IllegalStateException(ex);}
    }
    static String b64(byte[] b) {return Base64.getEncoder().encodeToString(b);}
    private static byte[] decoded(Input in) throws IOException {
        int max=(in.kind()==Kind.HTML||in.kind()==Kind.JSON)?MAX_HTML:MAX_SCRIPT;
        if(in.data().length==0 || in.data().length>MAX_INPUT) throw new IOException("size");
        String encoding=in.encoding().toLowerCase(Locale.ROOT).strip();
        if(encoding.isEmpty() || encoding.equals("identity")) {
            if(in.data().length>max) throw new IOException("size");
            return in.data();
        }
        var raw=new ByteArrayInputStream(in.data());
        try(InputStream stream=switch(encoding) {
            case "gzip","x-gzip" -> new GZIPInputStream(raw);
            case "deflate" -> new InflaterInputStream(raw);
            default -> throw new IOException("coding");
        }) {
            byte[] result=stream.readNBytes(max+1);
            if(result.length==0 || result.length>max) throw new IOException("size");
            return result;
        }
    }
    Capture analyze(Input in) throws IOException {
        if(!scope.test(in.uri().toString())) return null;
        byte[] bytes=decoded(in);
        Location loc=where(in.uri());
        var hits=markers.review(bytes);
        if(in.kind()==Kind.MAP) return new Capture(loc,null,null,MapSummary.parse(bytes),null,hits);
        if(in.kind()==Kind.JSON) return new Capture(loc,null,null,null,JsonShape.count(bytes),hits);
        if(in.kind()==Kind.HTML) {
            if(!Set.of("","utf-8","utf8","us-ascii").contains(in.charset())) throw new IOException("charset");
            String html=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            return new Capture(loc,null,page(in.uri(),html),null,null,hits);
        }
        Map<Integer,String> hashes=new HashMap<>();
        for(int bits:new int[]{256,384,512}) hashes.put(bits,b64(digest(bits).digest(bytes)));
        int lines=1;
        for(byte b:bytes) if(b=='\n')lines++;
        String coding=in.encoding().isBlank()?"identity":in.encoding().toLowerCase(Locale.ROOT).strip();
        String first=new String(bytes,0,Math.min(bytes.length,32768),StandardCharsets.UTF_8);
        String tail=new String(bytes,Math.max(0,bytes.length-8192),Math.min(bytes.length,8192),StandardCharsets.UTF_8);
        var scriptHits=new ArrayList<>(hits);
        MapLink map=sourceMap(in,bytes,tail,scriptHits);
        return new Capture(loc,new Script(in.seen(),bytes.length,in.data().length,lines,coding,cache(in.cache()),
                in.nosniff(),Map.copyOf(hashes),versions(first),map),null,null,null,List.copyOf(scriptHits));
    }
    private static String cache(String value) {
        Set<String> directives=new HashSet<>();
        for(String part:value.toLowerCase(Locale.ROOT).split(",")) directives.add(part.split("=",2)[0].strip());
        List<String> labels=List.of("no-store","no-cache","private","public","immutable","max-age","must-revalidate","stale-while-revalidate");
        return value.isBlank()?"No header":String.join(", ",labels.stream().filter(directives::contains).toList())
                .replaceFirst("^$","Other policy");
    }
    private static final Pattern VERSION=Pattern.compile(
        "(?im)^[ \\t]{0,16}(?:/\\*[!*]?|//|\\*)[ \\t]{0,12}(jquery(?: javascript library)?|bootstrap|lodash|vue(?:\\.js)?|angularjs|react(?:-dom)?|moment(?:\\.js)?|axios|preact|d3|backbone(?:\\.js)?|underscore(?:\\.js)?|alpinejs|handlebars(?:\\.js)?|chart\\.js|webpack)[ \\t]{1,8}v?([0-9]{1,5}\\.[0-9]{1,5}\\.[0-9]{1,5})(?=[ \\t\\r\\n*|]|$)");
    static Map<String,String> versions(String text) {
        var m=VERSION.matcher(text); Map<String,String> out=new TreeMap<>();
        while(m.find() && out.size()<16) {
            String name=m.group(1).toLowerCase(Locale.ROOT).split(" ")[0];
            if(!name.equals("chart.js")) name=name.replace(".js","");
            out.putIfAbsent(name,m.group(2));
        }
        return Collections.unmodifiableMap(out);
    }

    private static final Pattern DIRECTIVE=Pattern.compile("(?m)^[ \\t]{0,32}(?://[#@]|/\\*[#@])[ \\t]{0,8}sourceMappingURL[ \\t]{0,8}=[ \\t]{0,8}");
    private MapLink sourceMap(Input in,byte[] bytes,String tail,List<Markers.Hit> hits) {
        String ref=in.mapHeader().strip();
        String kind="Header";
        if(ref.isEmpty()) {
            var m=DIRECTIVE.matcher(tail); int last=-1;
            while(m.find())last=m.end();
            if(last<0 && bytes.length>8192) {
                // A long inline map may put its directive outside the ordinary trailer.
                String probe=new String(bytes,Math.max(0,bytes.length-384*1024),Math.min(bytes.length,384*1024),StandardCharsets.ISO_8859_1);
                m=DIRECTIVE.matcher(probe);
                while(m.find())last=m.end();
                if(last>=0) tail=probe;
            }
            if(last<0)return new MapLink("None observed",null,null);
            int end=last;
            while(end<tail.length() && !Character.isWhitespace(tail.charAt(end)))end++;
            ref=tail.substring(last,end);
            if(ref.endsWith("*/"))ref=ref.substring(0,ref.length()-2);
            kind="Comment";
        }
        if(ref.regionMatches(true,0,"data:",0,5)) {
            int split=ref.indexOf(',');
            if(split>0 && split<=100 && ref.length()<=384*1024 &&
                    ref.substring(0,split).toLowerCase(Locale.ROOT).matches("data:application/json(?:;charset=utf-8)?;base64")) {
                try {
                    byte[] map=Base64.getDecoder().decode(ref.substring(split+1));
                    MapSummary stats=MapSummary.parse(map);
                    for(var hit:markers.review(map))hits.add(new Markers.Hit(hit.category(),"Inline map · "+hit.form()));
                    return new MapLink("Inline",null,stats);
                }
                catch(IOException | RuntimeException ignored) { /* fall through to a non-verdict */ }
            }
            return new MapLink("Inline · unverified format",null,null);
        }
        URI target=resolve(in.uri(),ref);
        if(target==null || !scope.test(target.toString()))return new MapLink(kind+" · unlinked",null,null);
        return new MapLink(kind,where(target).id(),null);
    }

    private static URI resolve(URI base,String ref) {
        if(base==null || ref.isBlank() || ref.length()>4096 || ref.startsWith("#") || ref.startsWith("?"))return null;
        try {return web(base.resolve(ref.strip()).toString());}catch(IllegalArgumentException ex){return null;}
    }
    private Page page(URI uri,String html) {
        var doc=Parser.htmlParser().setMaxDepth(96).parseInput(html,"");
        Element baseTag=doc.selectFirst("base[href]");
        URI base=baseTag==null?uri:resolve(uri,baseTag.attr("href"));
        int inline=0,excluded=0,scanned=0;
        List<Tag> tags=new ArrayList<>();
        for(Element el:doc.getElementsByTag("script")) {
            if(++scanned>MAX_TAGS)break;
            String type=el.attr("type").strip().split(";",2)[0].toLowerCase(Locale.ROOT);
            if(!type.isEmpty() && !JS.contains(type) && !type.equals("module"))continue;
            if(!el.hasAttr("src")){inline++;continue;}
            URI u=resolve(base,el.attr("src"));
            if(u==null || !scope.test(u.toString())) {excluded++;continue;}
            tags.add(new Tag(where(u),!origin(uri).equals(origin(u)),integrity(el.attr("integrity"))));
        }
        return new Page(List.copyOf(tags),inline,excluded,scanned>MAX_TAGS);
    }

    static Integrity integrity(String attr) {
        if(attr.isBlank()) return new Integrity("Absent",0,Set.of());
        Integrity invalid=new Integrity("Unverified",0,Set.of());
        if(attr.length()>2048)return invalid;
        Set<String> digests=new HashSet<>(); int max=0;
        for(String token:attr.strip().split("\\s+")) {
            int sep=token.indexOf('-');
            if(sep<0)continue;
            int bits=switch(token.substring(0,sep)) {case "sha256"->256;case "sha384"->384;case "sha512"->512;default->0;};
            if(bits==0) continue;
            try {
                String value=token.substring(sep+1).replace('-','+').replace('_','/');
                byte[] hash=Base64.getDecoder().decode(value);
                if(hash.length!=bits/8) return invalid;
                if(bits>max){max=bits;digests.clear();}
                if(bits==max)digests.add(b64(hash));
            }catch(IllegalArgumentException ex){return invalid;}
        }
        return max==0?invalid:new Integrity("SHA-"+max,max,Set.copyOf(digests));
    }
}
