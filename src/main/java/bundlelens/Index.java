package bundlelens;

import java.time.Instant;
import java.util.*;
import static bundlelens.Analyzer.*;

/** Shared by the capture worker and passive audits. A snapshot contains summaries only. */
final class Index {
    static final int MAX_SCRIPTS=500,MAX_PAGES=100,MAX_MAPS=200,VERSIONS=4;
    private final LinkedHashMap<String,History> scripts=new LinkedHashMap<>();
    private final LinkedHashMap<String,Capture> pages=new LinkedHashMap<>(),maps=new LinkedHashMap<>();
    private final LinkedHashMap<String,Capture> jsonRows=new LinkedHashMap<>(),hits=new LinkedHashMap<>();
    private final Map<String,Script> baseline=new HashMap<>();
    private Instant frozen;
    int evictions;
    private static final class History {
        private final LinkedHashMap<String,Script> builds=new LinkedHashMap<>();
        Location loc;
        Script latest;
        int reads;
        void update(Capture c) {
            loc=c.loc(); latest=c.script(); reads++;
            builds.remove(latest.sha());
            builds.put(latest.sha(),latest);
            if(builds.size()>VERSIONS) builds.remove(builds.keySet().iterator().next());
        }
    }
    private <T> void keep(LinkedHashMap<String,T> index,String id,T value,int limit) {
        index.remove(id);
        index.put(id,value);
        if(index.size()>limit) {
            index.remove(index.keySet().iterator().next());evictions++;
        }
    }
    synchronized void add(Capture c) {
        String id=c.loc().id();
        if(!c.hits().isEmpty())keep(hits,id,c,200);
        if(c.shape()!=null)keep(jsonRows,id,c,200);
        else if(c.script()!=null) {
            History h=scripts.getOrDefault(id,new History());h.update(c);
            keep(scripts,id,h,MAX_SCRIPTS);
        } else if(c.page()!=null)keep(pages,id,c,MAX_PAGES);
        else keep(maps,id,c,MAX_MAPS);
    }
    // Only consider declarations from the page being audited or referring to the audited script.
    // Missing, unsupported and mixed comparisons stay in the tab.
    synchronized boolean addAndCompare(Capture capture) {
        add(capture);
        if(capture.page()!=null) {
            for(Tag tag:capture.page().tags())if(differs(tag))return true;
        } else if(capture.script()!=null) {
            for(Capture page:pages.values())for(Tag tag:page.page().tags())
                if(tag.target().id().equals(capture.loc().id())&&differs(tag))return true;
        }
        return false;
    }
    private boolean differs(Tag tag) {
        History h=scripts.get(tag.target().id());
        return tag.integrity().bits()>0 && h!=null && !h.builds.isEmpty()
                && h.builds.values().stream().noneMatch(tag.integrity()::matches);
    }
    synchronized void freeze() {
        baseline.clear();
        scripts.forEach((id,h)->baseline.put(id,h.latest));
        frozen=scripts.isEmpty()?null:Instant.now();
    }
    synchronized void clear() {scripts.clear();pages.clear();maps.clear();jsonRows.clear();hits.clear();baseline.clear();frozen=null;evictions=0;}

    enum Section {
        SCRIPTS("Bundles", "Script","Bytes","Versions","Other copies","Source map","Cache"),
        INTEGRITY("Integrity","Script","Page","Origin","Metadata","Comparison"),
        MAPS("Source maps","Resource","Evidence","Sources","Embedded","Names","Known packages"),
        PACKAGES("Libraries","Resource","Library","Version","Evidence","Origin labels"),
        CHANGES("Changes","Script","Result","Bytes Δ","Cache","nosniff","Libraries","Map"),
        PAGES("Pages","Document","Linked","Inline","Excluded","With SRI","Examined"),
        JSON("JSON","Resource","Objects","Arrays","Fields","Depth","Values"),
        MARKERS("Leak tests","Resource","Test marker","Representation","Input");
        final String label; final List<String> columns;
        Section(String label,String... headers){this.label=label;this.columns=List.of(headers);}
    }
    // The first one or two columns carry a label for local display and a separate alias for exports.
    record Line(String key, Location asset, Location document, List<Object> values, String info, boolean attention) {
        Object cell(int column) {
            if(column==0)return asset.label();
            if(column==1 && document!=null)return document.label();
            return values.get(column-(document==null?1:2));
        }
        String details(){return asset.label()+"\n"+(document==null?"":"Page    "+document.label()+"\n")+"\n"+info;}
    }
    record Snapshot(Map<Section,List<Line>> tables,int scripts,int pages,int verified,int compared,
                    int changed,Instant frozen,long skipped,int evictions) {
        String stats(){return "Bundles   "+scripts+"      Pages   "+pages+"      SRI matches   "+verified+" / "+compared+
                "      Changed   "+changed+"      Test hits   "+tables.get(Section.MARKERS).size()+"      Skipped   "+skipped+"      Evicted   "+evictions;}
    }

    private static String show(Map<String,String> versions) {
        if(versions.isEmpty())return "No recognized banner";
        return String.join(", ",versions.entrySet().stream().map(e->e.getKey()+" "+e.getValue()).toList());
    }
    private static String delta(long n) {return (n>0?"+":"")+n;}
    private static String diff(Object a,Object b) {return Objects.equals(a,b)?"Same":"Changed";}
    private MapSummary linked(MapLink link) {
        if(link.inline()!=null)return link.inline();
        return link.key()!=null && maps.containsKey(link.key()) ? maps.get(link.key()).map() : null;
    }
    private static String labelKey(Location loc,String name){return loc.origin()+" "+name;}

    synchronized Snapshot snapshot(long skipped) {
        Map<Section,List<Line>> tables=new EnumMap<>(Section.class);
        for(Section s:Section.values())tables.put(s,new ArrayList<>());
        Map<String,Integer> duplicates=new HashMap<>();
        Map<String,Set<String>> versions=new HashMap<>();
        for(History h:scripts.values()) {
            duplicates.merge(h.latest.sha(),1,Integer::sum);
            h.latest.versions().forEach((name,v)->versions.computeIfAbsent(labelKey(h.loc,name),k->new TreeSet<>()).add(v));
        }
        int verified=0,compared=0,changed=0;
        Set<String> referencedMaps=new HashSet<>();
        for(History h:scripts.values()) {
            Script now=h.latest;
            String id=h.loc.id();
            int copies=duplicates.get(now.sha());
            MapLink link=now.map();
            MapSummary summary=linked(link);
            String mapState=link.kind()+(link.key()!=null ? summary==null?" · unseen":" · captured" : "");
            StringBuilder detail=new StringBuilder();
            detail.append("Analyzed   ").append(now.seen()).append("     /     Observations   ").append(h.reads)
                .append("\nDecoded bytes   ").append(now.size()).append("     /     Input bytes   ").append(now.wireSize())
                .append("     /     Encoding   ").append(now.coding()).append("     /     Lines   ").append(now.lines())
                .append("\nCache-Control   ").append(now.cache()).append("     /     nosniff   ").append(now.nosniff()?"Present":"Not observed")
                .append("\nLibraries   ").append(show(now.versions())).append("\nSource map   ").append(mapState)
                .append(summary==null?"":"   ·   "+summary.summary())
                .append("\n\nObserved digest for integrity comparison\n").append(now.signature())
                .append("\nConfirm the build through a trusted channel before using this digest in production.\n")
                .append("\nRetained versions for this exact URL, including query variants as separate resources\n");
            for(Script past:h.builds.values())detail.append(past.seen()).append("    ").append(past.size())
                .append(" bytes    SHA-256  ").append(past.sha()).append("\n");
            tables.get(Section.SCRIPTS).add(new Line(id,h.loc,null,List.of(now.size(),h.builds.size(),copies-1,mapState,now.cache()),
                    detail.toString(),copies>1 || h.builds.size()>1));
            now.versions().forEach((name,v)->{
                var labels=versions.get(labelKey(h.loc,name));
                tables.get(Section.PACKAGES).add(new Line(id+":"+name,h.loc,null,List.of(name,v,"Banner",labels.size()),
                        "Version label in a leading comment. A banner can be outdated.\nVersions on this origin   "+
                                String.join(", ",labels)+"\nCheck the actual dependency inventory before drawing a conclusion.",labels.size()>1));
            });
            if(!link.kind().equals("None observed")) {
                addMap(tables,h.loc,mapState,summary);
                if(link.key()!=null && summary!=null)referencedMaps.add(link.key());
            }
            Script before=baseline.get(id);
            if(frozen!=null) {
                boolean fresh=before==null;
                boolean bytesChanged=!fresh && !before.sha().equals(now.sha());
                boolean metadataChanged=!fresh && (!before.cache().equals(now.cache()) || before.nosniff()!=now.nosniff()
                        || !before.map().equals(now.map()));
                boolean notReviewed=!fresh && before==now;
                String state=fresh?"New":notReviewed?"Not recaptured":bytesChanged?"Content changed":
                        metadataChanged?"Settings changed":"Same";
                if(bytesChanged||metadataChanged)changed++;
                String notes=fresh?"First observed after baseline.":notReviewed?"No later sample has been compared yet.":
                        "Decoded size   "+before.size()+" → "+now.size()+" bytes\n"+
                        "Cache policy   "+before.cache()+" → "+now.cache()+"\n"+
                        "Libraries   "+show(before.versions())+" → "+show(now.versions())+"\n"+
                        "SHA-256 before   "+before.sha()+"\nSHA-256 now       "+now.sha()+
                        "\n\nA different digest can reflect a deployment or a different representation. Check the expected release.";
                tables.get(Section.CHANGES).add(new Line(id,h.loc,null,List.of(state,fresh||notReviewed?"—":delta(now.size()-before.size()),
                        fresh||notReviewed?"—":diff(before.cache(),now.cache()),fresh||notReviewed?"—":diff(before.nosniff(),now.nosniff()),
                        fresh||notReviewed?"—":diff(before.versions(),now.versions()),fresh||notReviewed?"—":diff(before.map(),now.map())),notes,bytesChanged||metadataChanged||fresh));
            }
        }
        maps.forEach((id,c)->{if(!referencedMaps.contains(id))addMap(tables,c.loc(),"Map response",c.map());});
        for(Capture c:pages.values()) {
            int valid=0,n=0;
            for(Tag tag:c.page().tags()) {
                History h=scripts.get(tag.target().id());
                Integrity sri=tag.integrity();
                String status;
                if(sri.bits()==0)status=sri.status().equals("Absent")?"No integrity tag":"Unsupported metadata";
                else if(h==null) {status="Script not captured";valid++;}
                else {
                    valid++; compared++;
                    long count=h.builds.values().stream().filter(sri::matches).count();
                    if(count==h.builds.size()){status="Match";verified++;}
                    else if(count>0)status="Mixed versions";
                    else status="No match";
                }
                String info="Comparison   "+status+"\nMetadata   "+sri.status()+"\nRetained versions   "+
                        (h==null?0:h.builds.size())+"\n"+
                        (h!=null && sri.bits()!=0?"Latest observed bytes   "+(sri.matches(h.latest)?"Match":"No match")+"\n":"")+
                        "\nUses the strongest supported hash in the script tag and the exact URL, including its query. "+
                        "The page and script might come from different sessions or deployments. This check cannot establish browser enforcement or tampering.";
                tables.get(Section.INTEGRITY).add(new Line(c.loc().id()+"#"+n++,tag.target(),c.loc(),
                        List.of(tag.crossOrigin()?"Cross-origin":"Same",sri.status(),status),info,
                        status.equals("No match")||status.equals("Mixed versions")));
            }
            Page p=c.page();
            tables.get(Section.PAGES).add(new Line(c.loc().id(),c.loc(),null,
                    List.of(p.tags().size(),p.inline(),p.excluded(),valid,p.limited()?"First "+MAX_TAGS:"All tags"),
                    "Linked counts scoped external scripts. Inline counts executable script elements without src. "+
                    "Excluded covers invalid or out-of-scope references. With SRI counts supported hash metadata only. "+
                    "No scripts are executed. Dynamically inserted tags may be absent.",p.limited()));
        }
        jsonRows.forEach((id,c)->{
            JsonShape j=c.shape();
            tables.get(Section.JSON).add(new Line(id,c.loc(),null,List.of(j.objects(),j.arrays(),j.fields(),j.depth(),j.values()),
                    "Only structural counters are retained. Values counts scalar entries. Field counts include repeated keys across objects. The original JSON was discarded.",false));
        });
        hits.forEach((id,c)->{
            for(Markers.Hit hit:c.hits()) tables.get(Section.MARKERS).add(new Line(id+hit.category()+hit.form(),c.loc(),null,
                    List.of(hit.category(),hit.form(),c.shape()!=null?"JSON":c.map()!=null?"Map":c.page()!=null?"HTML":"Script"),
                    "A session-generated test marker was observed in this capture. Confirm whether your test fixture was supposed to reach the browser. "+
                    "Only the last positive capture for this URL is shown. This is not evidence of a real credential.",true));
        });
        tables.replaceAll((k,v)->{Collections.reverse(v);return List.copyOf(v);});
        return new Snapshot(Map.copyOf(tables),scripts.size(),pages.size(),verified,compared,changed,frozen,skipped,evictions);
    }
    private static void addMap(Map<Section,List<Line>> tables,Location loc,String state,MapSummary data) {
        String description=data==null?"The reference could not be paired with a supported captured map. No request was sent.":
            data.summary()+"\nCounts represent entries in a regular version 3 map. Embedded strings were counted and discarded. "+
            "Index maps and full mapping validation are outside this review.";
        var cells=data==null?List.<Object>of(state,"—","—","—","—"):
                List.<Object>of(state,data.sources(),data.embedded(),data.names(),data.packages().isEmpty()?"—":String.join(", ",data.packages()));
        tables.get(Section.MAPS).add(new Line(loc.id(),loc,null,cells,description,data!=null && data.embedded()>0));
        if(data!=null)for(String name:data.packages())
            tables.get(Section.PACKAGES).add(new Line(loc.id()+":map:"+name,loc,null,List.of(name,"—","Map hint","—"),
                    "A source entry included a recognized public library name. The original name was discarded. "+
                    "This hint cannot establish which version shipped.",false));
    }
}
