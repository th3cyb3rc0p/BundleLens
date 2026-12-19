package bundlelens;

import java.io.*;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.zip.*;
import javax.swing.SwingUtilities;
import static java.nio.charset.StandardCharsets.UTF_8;
import static bundlelens.Analyzer.*;
import static bundlelens.Index.*;

public final class Suite {
    static int count;
    static void ok(boolean flag,String name){if(!flag)throw new AssertionError(name);count++;}
    interface Job{void run() throws Exception;}
    static void rejected(Job job,String message)throws Exception{
        try{job.run();throw new AssertionError(message);}
        catch(IOException|IllegalArgumentException expected){count++;}
    }
    static final String ORIGIN="https://app.example.test/";
    static final String BANNER="/*! jQuery v3.7.1 | example */\nconst demo = true;";
    static final String MAP="""
        {"version":3,"sources":["./node_modules/react/index.js","/internal/PRIVATE.ts","node_modules/company-private/lib.js"],
         "names":["DO_NOT_EXPORT"],"sourcesContent":[null,"PRIVATE-CODE",null],"mappings":"AAAA"}
        """;
    static final Analyzer A=new Analyzer(u->u.startsWith(ORIGIN)||u.startsWith("https://assets.example.test/"));
    static Input input(String name,Kind kind,byte[] data,String encoding,String header) {
        return new Input(URI.create(ORIGIN+name),kind,data,encoding,"public, max-age=3600, immutable",header,true,"utf-8",Instant.now());
    }
    static Capture capture(String name,Kind kind,String data)throws Exception{
        return A.analyze(input(name,kind,data.getBytes(UTF_8),"",""));
    }
    static Capture js(String name,String data)throws Exception{return capture(name,Kind.SCRIPT,data);}
    static Capture html(String data)throws Exception{return capture("page/hello.html",Kind.HTML,data);}
    static String tag(String url,String metadata){return "<script src=\""+url+"\" integrity=\""+metadata+"\"></script>";}
    static String hash(int bits,String data){return "sha"+bits+"-"+b64(digest(bits).digest(data.getBytes(UTF_8)));}
    static List<Line> rows(Index idx,Section section){return idx.snapshot(0).tables().get(section);}
    static byte[] compressed(byte[] source,boolean gzip)throws Exception{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        try(OutputStream z=gzip?new GZIPOutputStream(out):new DeflaterOutputStream(out)){z.write(source);}
        return out.toByteArray();
    }
    static void bytes()throws Exception{
        ok(kind(web(ORIGIN+"app.js"),"application/javascript;charset=utf-8")==Kind.SCRIPT,"type");
        ok(kind(web(ORIGIN+"app.js"),"text/html")==Kind.HTML,"HTML fallback");
        ok(kind(web(ORIGIN+"app.js"),"application/json")==Kind.JSON,"json is not a script");
        ok(kind(web(ORIGIN+"app.js.map"),"application/json")==Kind.MAP,"map mime");
        ok(A.where(web(ORIGIN+"x.js?q=a")).id().equals(A.where(web(ORIGIN+"x.js?q=a#hash")).id()),"ignore fragment");
        ok(!A.where(web(ORIGIN+"x.js?q=1")).id().equals(A.where(web(ORIGIN+"x.js?q=2")).id()),"separate queries");
        ok(!A.where(web(ORIGIN+"folder/demo.js?SECRET")).label().contains("SECRET"),"hide query");
        ok(A.where(web(ORIGIN+"x.js")).id().equals(A.where(web("https://APP.example.test:443/x.js")).id()),"canonical authority");
        for(String u:List.of("file:///x","https://user:pass@x/","https://x:90000/","https://x:0/","javascript:void(0)"))
            rejected(()->web(u),"reject unsafe input");
        ok(new Analyzer(u->false).analyze(input("demo",Kind.HTML,new byte[2],"",""))==null,"scope");
        var simple=js("a.js",BANNER);
        ok(simple.script().versions().get("jquery").equals("3.7.1"),"recognized banner");
        ok(js("a.js","let s='jQuery 1.2.3';").script().versions().isEmpty(),"non-banner ignored");
        ok(simple.script().signature().equals(hash(384,BANNER)),"digest");
        ok(js("a.js","abc").script().sha().equals("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="),"SHA256 known bytes");
        for(boolean gzip:List.of(true,false)) {
            var packed=compressed(BANNER.getBytes(UTF_8),gzip);
            var decoded=A.analyze(input("a.js",Kind.SCRIPT,packed,gzip?"gzip":"deflate",""));
            ok(decoded.script().digests().equals(simple.script().digests()),"decoded hash");
            ok(decoded.script().wireSize()==packed.length,"input bytes");
        }
        rejected(()->A.analyze(input("a",Kind.SCRIPT,new byte[MAX_INPUT+1],"","")),"input bound");
        rejected(()->A.analyze(input("a",Kind.SCRIPT,compressed(new byte[MAX_SCRIPT+1],true),"gzip","")),"expansion bound");
        rejected(()->A.analyze(input("a",Kind.HTML,new byte[MAX_HTML+1],"","")),"HTML bound");
        for(String unsupported:List.of("br","unknown","gzip","deflate"))
            rejected(()->A.analyze(input("a",Kind.SCRIPT,new byte[]{1,2,3},unsupported,"")),"reject unknown coding or corrupted input");
    }
    static void tags()throws Exception{
        String good=hash(384,BANNER),strong=hash(512,BANNER),bad=hash(512,"other");
        var script=js("lib/app.js?release=2",BANNER);
        ok(integrity(good).matches(script.script()),"single digest");
        ok(!integrity(good+" "+bad).matches(script.script()),"stronger candidate takes precedence");
        ok(integrity(bad+" "+strong).matches(script.script()),"one of equal strength");
        ok(integrity("sha384-garbage").bits()==0,"malformed supported token");
        ok(integrity("md5-other").bits()==0,"unsupported digest");
        ok(integrity("").status().equals("Absent"),"empty");
        var page=html("<base href='/lib/'>"+tag("app.js?release=2",good)+tag("app.js?release=3",good)+
                tag("https://elsewhere.test/ignore.js",strong)+tag("https://assets.example.test/vue.js","")+
                "<script type='application/json'>{}</script><script>1</script>");
        ok(page.page().tags().size()==3 && page.page().inline()==1 && page.page().excluded()==1,"HTML scope and script semantics");
        ok(page.page().tags().get(0).target().id().equals(script.loc().id()),"relative resolution");
        ok(page.page().tags().get(2).crossOrigin(),"external tag");
        ok(html(tag("test.js",good).repeat(80)).page().limited(),"bounded parser");
        Index index=new Index();index.add(page);
        ok(index.snapshot(0).compared()==0,"unseen capture");
        index.add(script);
        ok(index.snapshot(0).verified()==1&&index.snapshot(0).compared()==1,"join with exact query");
        ok(rows(index,Section.INTEGRITY).stream().anyMatch(l->l.values().contains("Script not captured")),"missing labelled");
        index.add(js("lib/app.js?release=2","after"));
        ok(rows(index,Section.INTEGRITY).stream().anyMatch(l->l.values().contains("Mixed versions")),"variant evidence");
        ok(index.snapshot(0).verified()==0,"mixed excluded");
        Index one=new Index();one.add(script);one.add(html(tag("/lib/app.js?release=2",bad)));
        ok(rows(one,Section.INTEGRITY).get(0).values().contains("No match"),"negative digest");
    }
    static void maps()throws Exception{
        var summary=MapSummary.parse(MAP.getBytes(UTF_8));
        ok(summary.sources()==3&&summary.embedded()==1&&summary.names()==1,"summary counts");
        ok(summary.packages().equals(List.of("react")),"public labels only");
        ok(!summary.toString().contains("PRIVATE"),"no private details");
        for(String invalid:List.of("{}","[]","{broken",MAP+"[]",MAP.replace(":3,",":2,"),MAP.replace("\"version\"","\"version\":3,\"version\""),
                "{\"version\":3,\"sections\":[]}","{\"version\":3,\"mappings\":1,\"sources\":[]}"))
            rejected(()->MapSummary.parse(invalid.getBytes(UTF_8)),"invalid map");
        String inline="//# sourceMappingURL=data:application/json;base64,"+b64(MAP.getBytes(UTF_8));
        ok(js("a.js",inline).script().map().inline().equals(summary),"inline stats");
        ok(js("a.js","//# sourceMappingURL=data:application/json;base64,@@@@").script().map().inline()==null,"invalid base64");
        String ref="//# sourceMappingURL=demo.js.map";
        var linked=js("src/demo.js",ref);
        var map=capture("src/demo.js.map",Kind.MAP,MAP);
        ok(map.loc().id().equals(linked.script().map().key()),"linked map");
        var override=A.analyze(input("src/demo.js",Kind.SCRIPT,inline.getBytes(UTF_8),"","demo.js.map"));
        ok(override.script().map().key().equals(map.loc().id())&&override.script().map().inline()==null,"header precedence");
        ok(js("demo.js","//# sourceMappingURL=https://elsewhere.test/file.map").script().map().key()==null,"out of scope");
        var store=new Index();store.add(linked);
        ok(rows(store,Section.MAPS).get(0).values().get(0).toString().contains("unseen"),"unpaired");
        store.add(map);ok(rows(store,Section.MAPS).size()==1 && rows(store,Section.MAPS).get(0).attention(),"paired");
        ok(rows(store,Section.PACKAGES).size()==1,"source map package hint");
    }
    static Index populated()throws Exception {
        Index index=new Index();
        index.add(js("assets/app.js?version=PRIVATE",BANNER));
        index.add(html(tag("/assets/app.js?version=PRIVATE",hash(384,BANNER))));
        index.add(js("vendor-b.js",BANNER));index.add(js("vendor-a.js","/*! jQuery v3.6.0 */"));
        index.add(js("main.js","//# sourceMappingURL=main.js.map"));
        index.add(capture("main.js.map",Kind.MAP,MAP));
        index.add(capture("example.json",Kind.JSON,"{\"example\":[1,true,\""+A.markers.display().split("\n")[0]+"\"]}"));
        index.freeze();index.add(js("assets/app.js?version=PRIVATE","let release = 4;"));
        index.add(js("more.js",BANNER));return index;
    }
    static void changes()throws Exception{
        var data=populated().snapshot(0);
        ok(data.changed()==1,"delta count");
        ok(data.tables().get(Section.CHANGES).stream().anyMatch(l->l.values().contains("New")),"new asset");
        ok(data.tables().get(Section.CHANGES).stream().anyMatch(l->l.values().contains("Not recaptured")),"recapture needed");
        ok(data.tables().get(Section.PACKAGES).stream().anyMatch(Line::attention),"label variation");
        ok(data.tables().get(Section.SCRIPTS).stream().anyMatch(l->(int)l.cell(3)>0),"shared bytes");
        for(Section s:Section.values())for(Line l:data.tables().get(s))
            ok(l.values().size()+(l.document()==null?1:2)==s.columns.size(),"data shape");
        Index i=new Index();i.add(js("x","123"));i.freeze();i.add(js("x","123"));
        ok(rows(i,Section.CHANGES).get(0).values().contains("Same"),"new capture unchanged");
        i.add(A.analyze(new Input(URI.create(ORIGIN+"x"),Kind.SCRIPT,"123".getBytes(UTF_8),"","no-cache","",true,"",Instant.now())));
        ok(rows(i,Section.CHANGES).get(0).values().contains("Settings changed"),"same bytes, new policy");
        for(int n=0;n<6;n++)i.add(js("x","rev"+n));
        ok(rows(i,Section.SCRIPTS).get(0).cell(2).equals(4),"version limit");
        i.clear();ok(i.snapshot(0).frozen()==null&&i.snapshot(0).scripts()==0,"clear index");
        for(int n=0;n<MAX_SCRIPTS+2;n++)i.add(js("s"+n,"a"));
        ok(i.snapshot(0).scripts()==MAX_SCRIPTS && i.evictions==2,"resource cap");
        for(String report:List.of(Export.json(data),Export.html(data))) {
            for(String field:List.of("example.test","PRIVATE","DO_NOT_EXPORT","company-private","assets/app.js","vendor-a.js","release =","<script","node_modules"))
                ok(!report.contains(field),"no raw material in report: "+field);
            ok(report.contains("Asset 1")&&report.contains("Mixed versions")&&report.contains("react"),"safe summaries");
        }
        var ref=new java.util.concurrent.atomic.AtomicReference<Panel>();
        SwingUtilities.invokeAndWait(()->{
            var panel=new Panel(new Panel.Actions(){
                public void watch(boolean b){} public void loadMap(){} public void freeze(){}
                public void clear(){}public void export(Snapshot s,java.nio.file.Path p,boolean j){}
                public void diagnostic(String stage,Throwable error){throw new AssertionError(stage,error);}
            },null,AdapterSuite.testUi());
            ref.set(panel);
            panel.update(data);
            for(Section s:Section.values()) {
                panel.tabs.setSelectedIndex(s.ordinal());
                var grid=panel.grids.get(s);
                ok(grid.items.size()==data.tables().get(s).size(),"display "+s);
                grid.table.getRowSorter().toggleSortOrder(1);
                ok(grid.selected()!=null && new String(grid.detail.getContents().getBytes(),UTF_8).contains(grid.selected().asset().label()),"selection after sort "+s);
            }
            panel.tabs.setSelectedIndex(1);panel.focus.doClick();
        });
        var panel=ref.get();
        var grid=panel.grids.get(Section.INTEGRITY);
        AdapterSuite.waitFor(()->grid.getRowCount()==1,"filter highlights");
        SwingUtilities.invokeAndWait(()->{
            panel.query.setText("MIX");
            panel.query.setText("nope");
            ok(grid.getRowCount()==1,"typing waits for debounce");
        });
        AdapterSuite.waitFor(()->grid.getRowCount()==0,"latest search wins");
        SwingUtilities.invokeAndWait(()->panel.query.setText("MIXED"));
        AdapterSuite.waitFor(()->grid.getRowCount()==1,"case-insensitive search");
        SwingUtilities.invokeAndWait(()->{
            panel.query.setText("stale");
            panel.tabs.setSelectedIndex(0);
            panel.query.setText("");panel.focus.doClick();
            ok(panel.grids.get(Section.SCRIPTS).getRowCount()==data.scripts(),"tab switch retires stale work");
            panel.query.setText("cancel");panel.dispose();
            ok(panel.grids.values().stream().allMatch(g->g.items.isEmpty()),"dispose clears grids");
        });
    }
    static void workedExample()throws Exception {
        var index=new Index();
        var declaration=tag("/app.js?v=1",hash(384,"/* release A */"));
        ok(!index.addAndCompare(html(declaration)),"example waits for the script");
        ok(!index.addAndCompare(js("app.js?v=1","/* release A */")),"example initial match");
        index.freeze();
        ok(!index.addAndCompare(js("app.js?v=1","/* release B */")),"one retained version still matches");
        ok(rows(index,Section.INTEGRITY).get(0).values().contains("Mixed versions")
                &&index.snapshot(0).changed()==1,"mixed SRI and baseline change are independent");
        index.clear();
        index.add(html(declaration));
        ok(index.addAndCompare(js("app.js?v=1","/* release B */")),"isolated release B differs");
    }
    public static void main(String[] args)throws Exception {
        bytes(); tags(); maps(); MarkersSuite.run(); workedExample(); AdapterSuite.run();
        System.out.println("PASS   "+count+" assertions across decoding, source maps, integrity, comparison, privacy, UI and Montoya integration");
    }
}
