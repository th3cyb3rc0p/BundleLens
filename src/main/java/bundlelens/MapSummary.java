package bundlelens;

import com.google.gson.Strictness;
import com.google.gson.stream.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Streaming counters for regular source maps. Source strings and paths are never returned. */
record MapSummary(int sources,int embedded,int names,List<String> packages) {
    private static final Set<String> PUBLIC=Set.of("react","react-dom","scheduler","vue","vue-router","lodash",
            "lodash-es","jquery","bootstrap","axios","webpack","typescript","angular","@angular/core","@vue/runtime-core",
            "d3","redux","react-redux","preact","next","nuxt","svelte","core-js","moment","dayjs","date-fns",
            "zone.js","rxjs","@babel/runtime","handlebars","chart.js","zod","express","backbone","underscore",
            "alpinejs","lit","immutable","styled-components","tslib","three","socket.io-client","@reduxjs/toolkit");
    String summary(){return sources+" source entries · "+embedded+" embedded · "+names+" names";}
    static MapSummary parse(byte[] bytes) throws IOException {
        if(bytes.length>Analyzer.MAX_SCRIPT)throw new IOException("size");
        try(var in=new JsonReader(new InputStreamReader(new ByteArrayInputStream(bytes),StandardCharsets.UTF_8.newDecoder()))) {
            in.setStrictness(Strictness.STRICT); in.setNestingLimit(32);
            boolean v3=false,mappings=false;
            int count=-1, embedded=0, entries=-1, names=0;
            Set<String> keys=new HashSet<>(),packages=new TreeSet<>();
            in.beginObject();
            while(in.hasNext()) {
                String key=in.nextName();
                if(keys.size()>128 || !keys.add(key))throw new IOException("fields");
                switch(key) {
                    case "version" -> {if(in.peek()!=JsonToken.NUMBER)throw new IOException();v3=in.nextString().equals("3");}
                    case "mappings" -> {mappings=in.peek()==JsonToken.STRING;in.skipValue();}
                    case "sources" -> {
                        count=0;in.beginArray();
                        while(in.hasNext()) {
                            if(++count>50000)throw new IOException("source count");
                            if(in.peek()==JsonToken.NULL)in.nextNull();
                            else if(in.peek()==JsonToken.STRING) knownPackage(in.nextString(),packages);
                            else throw new IOException("source entry");
                        }
                        in.endArray();
                    }
                    case "names","sourcesContent" -> {
                        int n=0;in.beginArray();
                        while(in.hasNext()) {
                            if(++n>250000)throw new IOException("entry count");
                            if(in.peek()==JsonToken.STRING){
                                if(key.equals("sourcesContent"))embedded++;
                            } else if(!key.equals("sourcesContent") || in.peek()!=JsonToken.NULL) throw new IOException("entry type");
                            in.skipValue();
                        }
                        in.endArray();
                        if(key.equals("names"))names=n;else entries=n;
                    }
                    case "sections" -> throw new IOException("indexed map");
                    default -> in.skipValue();
                }
            }
            in.endObject();
            if(!v3||!mappings||count<0||entries>count||in.peek()!=JsonToken.END_DOCUMENT)throw new IOException("map");
            return new MapSummary(count,embedded,names,List.copyOf(packages));
        } catch(IllegalStateException | IllegalArgumentException e){ throw new IOException("map"); }
    }
    private static void knownPackage(String path,Set<String> out) {
        if(path.length()>2048)return;
        String p="/"+path.replace('\\','/');
        int start=p.lastIndexOf("/node_modules/");
        if(start<0) return;
        String[] parts=p.substring(start+14).split("/",3);
        String name=parts[0].startsWith("@")&&parts.length>1 ? parts[0]+"/"+parts[1] : parts[0];
        if(PUBLIC.contains(name))out.add(name);
    }
}
