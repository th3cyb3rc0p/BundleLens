package bundlelens;

import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static bundlelens.Analyzer.*;
import static bundlelens.Suite.*;

final class MarkersSuite {
    static void run() throws Exception {
        var list=A.markers.display().split("\n");
        ok(new HashSet<>(List.of(list)).size()==4,"distinct session markers");
        for(String marker:list) {
            ok(A.markers.review(marker.getBytes(UTF_8)).size()==1,"exact marker");
            ok(A.markers.review(marker.substring(0,marker.length()-1).getBytes(UTF_8)).isEmpty(),"partial marker rejected");
            ok(new Markers().review(marker.getBytes(UTF_8)).isEmpty(),"other sessions ignored");
            for(String prefix:List.of("%","\\x","\\u00")) {
                var encoded=new StringBuilder();
                for(int i=0;i<marker.length();i++)encoded.append(prefix).append(Integer.toHexString(marker.charAt(i)));
                var result=A.markers.review(encoded.toString().getBytes(UTF_8));
                ok(result.size()==1&&result.get(0).form().equals("Escaped literal"),"escaped marker");
            }
            ok(A.markers.review(Base64.getEncoder().encode(marker.getBytes(UTF_8))).get(0).form().startsWith("Base64"),"base64 marker");
        }
        String json="{\"example\":[null,true,1,{\"privateName\":\""+list[1]+"\"}]}";
        var c=capture("asset.json",Kind.JSON,json);
        ok(c.shape().equals(new JsonShape(2,1,2,3,4)),"shape");
        ok(c.hits().size()==1&&c.hits().get(0).category().equals("Key"),"JSON hit");
        ok(!c.toString().contains(list[1])&&!c.toString().contains("privateName"),"discard values");
        for(String malformed:List.of("{broken","[] {}","null","123","[".repeat(66)+"0"+"]".repeat(66)))
            rejected(()->JsonShape.count(malformed.getBytes(UTF_8)),"malformed or excessive JSON");
        String map=MAP.replace("PRIVATE-CODE",list[2]);
        String ref="//# sourceMappingURL=data:application/json;base64,"+b64(map.getBytes(UTF_8));
        var script=js("bundle.js",ref);
        ok(script.hits().stream().anyMatch(x->x.category().equals("Session")&&x.form().startsWith("Inline map")),"inline source map marker");
        var packed=A.analyze(input("test.js",Kind.SCRIPT,compressed(list[3].getBytes(UTF_8),true),"gzip",""));
        ok(packed.hits().size()==1&&packed.hits().get(0).category().equals("Personal"),"compressed marker");
        var index=new Index();
        index.add(c);index.add(script);index.add(packed);
        index.add(capture("asset.json",Kind.JSON,"{}"));
        var snapshot=index.snapshot(0);
        ok(snapshot.tables().get(Index.Section.MARKERS).size()>=3,"positive observations kept");
        for(String result:List.of(Export.html(snapshot),Export.json(snapshot))) {
            ok(!result.contains("BLTEST_")&&!result.contains("privateName")&&!result.contains("SECRET"),"export omits marker values");
            ok(result.contains("Personal")&&result.contains("Inline map"),"report shows only categories and forms");
        }
    }
}
