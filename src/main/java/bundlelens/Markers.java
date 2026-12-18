package bundlelens;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.regex.Pattern;

/** Session-generated synthetic data only. No matcher accepts user input or a real credential. */
final class Markers {
    record Hit(String category,String form) {}
    private record Marker(String category,String literal,String encoded) {}
    private final List<Marker> markers;
    private static final Pattern ESCAPE=Pattern.compile("(?:%|\\\\x|\\\\u00)([0-9a-fA-F]{2})");
    Markers() {
        var random=new SecureRandom();
        var list=new ArrayList<Marker>();
        for(String label:List.of("Password","Key","Session","Personal")) {
            byte[] nonce=new byte[16];
            random.nextBytes(nonce);
            String literal="BLTEST_"+label.toUpperCase(Locale.ROOT)+"_"+HexFormat.of().formatHex(nonce);
            list.add(new Marker(label,literal,Base64.getEncoder().withoutPadding().encodeToString(literal.getBytes(StandardCharsets.US_ASCII))));
        }
        markers=List.copyOf(list);
    }
    String display(){return String.join("\n",markers.stream().map(Marker::literal).toList());}
    List<Hit> review(byte[] decoded) {
        if(decoded.length<39)return List.of();
        String text=new String(decoded,StandardCharsets.ISO_8859_1);
        List<Hit> hits=new ArrayList<>();
        for(var m:markers) {
            if(text.contains(m.literal())) hits.add(new Hit(m.category(),"Literal"));
            if(text.contains(m.encoded())) hits.add(new Hit(m.category(),"Base64 of marker"));
        }
        if(text.indexOf('%')>=0 || text.indexOf("\\x")>=0 || text.indexOf("\\u00")>=0) {
            var matcher=ESCAPE.matcher(text);
            StringBuilder buf=new StringBuilder();
            int last=0, count=0;
            while(matcher.find() && ++count<=100000) {
                buf.append(text,last,matcher.start());
                int end=matcher.end();
                buf.append((char)(Character.digit(text.charAt(end-2),16)*16+Character.digit(text.charAt(end-1),16)));
                last=end;
            }
            if(last!=0) {
                buf.append(text,last,text.length());
                for(var m:markers) if(buf.indexOf(m.literal())>=0 && !text.contains(m.literal()))
                    hits.add(new Hit(m.category(),"Escaped literal"));
            }
        }
        return List.copyOf(hits);
    }
}
