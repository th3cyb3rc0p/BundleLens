package bundlelens;

import com.google.gson.GsonBuilder;
import java.time.Instant;
import java.util.*;
import static bundlelens.Index.*;

/** The export path uses only fixed labels, counts and aliases. It never serializes the internal model. */
final class Export {
    record Table(String section,List<String> columns,List<List<Object>> rows) {}
    record Document(String version,String generated,String baseline,String totals,String caveat,List<Table> tables) {}
    private static final String NOTE="Observed, in-scope captures only. Comparison uses exact resource identities. Mixed versions and digest differences need release context. Map and package indicators are inventory hints.";
    private static Document prepare(Snapshot snapshot) {
        List<Table> tables=new ArrayList<>();
        Map<String,String> aliases=new HashMap<>();
        for(Section s:Section.values()) {
            List<List<Object>> rows=new ArrayList<>();
            for(Line item:snapshot.tables().get(s)) {
                List<Object> cells=new ArrayList<>();
                cells.add(aliases.computeIfAbsent(item.asset().id(),id->"Asset "+(aliases.size()+1)));
                if(item.document()!=null)cells.add(aliases.computeIfAbsent(item.document().id(),id->"Asset "+(aliases.size()+1)));
                cells.addAll(item.values());
                rows.add(cells);
            }
            tables.add(new Table(s.label,s.columns,rows));
        }
        return new Document("1.0.1",Instant.now().toString(),snapshot.frozen()==null?"No baseline":snapshot.frozen().toString(),snapshot.stats(),NOTE,tables);
    }
    static String json(Snapshot s) {
        return new GsonBuilder().setPrettyPrinting().create().toJson(prepare(s))+"\n";
    }
    private static String e(Object value) {
        return String.valueOf(value).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
                .replace("\"","&quot;").replace("'","&#39;");
    }
    private static void row(StringBuilder b,List<?> values,String tag) {
        b.append("<tr>");
        for(Object v:values)b.append('<').append(tag).append('>').append(e(v)).append("</").append(tag).append('>');
        b.append("</tr>");
    }
    static String html(Snapshot snapshot) {
        Document d=prepare(snapshot);
        StringBuilder b=new StringBuilder("""
            <!doctype html><html lang="en"><meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
            <title>BundleLens · Capture report</title><style>
            *{box-sizing:border-box}body{margin:0;color:#132f3b;background:#f3f6f7;font:15px/1.55 system-ui,sans-serif}
            main{max-width:1150px;padding:34px 4%;margin:auto}header{background:#113b41;border-radius:12px;padding:32px;color:white}
            header small{color:#93e3d4;letter-spacing:.16em;font-weight:700}h1{font-size:30px;margin:.1em 0 .5em}
            header div{white-space:pre-wrap;font-weight:600}nav{padding:16px 0;display:flex;gap:20px;flex-wrap:wrap}
            a{color:#146660;text-decoration:underline;text-underline-offset:.22em}h2{margin:30px 0 8px;font-size:21px}b{color:#367f76}
            section{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px;background:white}td,th{text-align:left;padding:11px 15px;vertical-align:top;border-bottom:1px solid #dde6e6}
            th{background:#dfeae9}tr{break-inside:avoid}tbody tr:nth-child(even){background:#f9fbfb}
            @media print{body,header{background:white;color:#132f3b}main{padding:0}nav{display:none}td,th{padding:6px}h2{break-after:avoid}}
            </style><main><header><small>BUNDLELENS · ALIASED RESOURCES</small><h1>JavaScript capture report</h1>
            """);
        b.append("<div>").append(e(d.totals())).append("</div></header><p>Generated ").append(e(d.generated()))
         .append(" &nbsp; · &nbsp; Baseline &nbsp; ").append(e(d.baseline())).append("</p><p>").append(e(d.caveat()))
         .append(" Only supported hash declarations with a captured script count toward the SRI denominator. Each asset alias is local to this report.</p><nav>");
        for(int i=0;i<d.tables().size();i++) {
            b.append("<a href='#s").append(i).append("'>").append(e(d.tables().get(i).section())).append("</a>");
        }
        b.append("</nav>");
        int i=0;
        for(Table t:d.tables()) {
            b.append("<h2 id='s").append(i++).append("'>").append(e(t.section())).append(" &nbsp;<b>")
                    .append(t.rows().size()).append("</b></h2><section>");
            if(t.rows().isEmpty())b.append("<p>No retained records in this section.</p>");
            else {
                b.append("<table><thead>");row(b,t.columns(),"th");b.append("</thead><tbody>");
                for(List<?> values:t.rows())row(b,values,"td");
                b.append("</tbody></table>");
            }
            b.append("</section>");
        }
        return b.append("</main></html>").toString();
    }
}
