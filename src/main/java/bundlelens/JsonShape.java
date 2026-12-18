package bundlelens;

import com.google.gson.Strictness;
import com.google.gson.stream.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

/** A bounded structure counter. No JSON names or scalar values are retained. */
record JsonShape(int objects,int arrays,int fields,int depth,int values) {
    static JsonShape count(byte[] bytes) throws IOException {
        if(bytes.length>Analyzer.MAX_HTML)throw new IOException("size");
        try(var in=new JsonReader(new InputStreamReader(new ByteArrayInputStream(bytes),StandardCharsets.UTF_8.newDecoder()))) {
            in.setStrictness(Strictness.STRICT);
            in.setNestingLimit(48);
            int objects=0,arrays=0,fields=0,depth=0,current=0,values=0,steps=0;
            while(in.peek()!=JsonToken.END_DOCUMENT) {
                if(++steps>100000)throw new IOException("bounds");
                switch(in.peek()){
                    case BEGIN_OBJECT -> {in.beginObject();objects++;current++;}
                    case BEGIN_ARRAY -> {in.beginArray();arrays++;current++;}
                    case END_ARRAY -> {in.endArray();current--;}
                    case END_OBJECT -> {in.endObject();current--;}
                    case NAME -> {in.nextName();fields++;}
                    default -> {in.skipValue();values++;}
                }
                depth=Math.max(depth,current);
            }
            if(current!=0 || objects+arrays==0)throw new IOException("structure");
            return new JsonShape(objects,arrays,fields,depth,values);
        }catch(IllegalStateException | IllegalArgumentException ex){throw new IOException("json");}
    }
}
