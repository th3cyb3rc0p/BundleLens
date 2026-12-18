package bundlelens;

import burp.api.montoya.*;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.*;
import java.awt.Component;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import javax.swing.*;
import static bundlelens.Analyzer.*;

/** Passive Montoya adapter. No transport calls, no request mutation and no project persistence. */
public final class BundleLens implements BurpExtension,HttpHandler,ContextMenuItemsProvider,Panel.Actions {
    private static final int LIMIT=1500, QUEUE=20;
    private static final class Session {
        final Index index=new Index();
        final Analyzer analyzer;
        final AtomicLong skipped=new AtomicLong();
        final AtomicBoolean dirty=new AtomicBoolean();
        Session(MontoyaApi api){analyzer=new Analyzer(url->api.scope().isInScope(url));}
        void skip(){skipped.incrementAndGet();dirty.set(true);}
    }
    private MontoyaApi api;
    private Panel ui;
    private volatile Session session;
    private volatile boolean watching=true,closed;
    private final AtomicBoolean refreshing=new AtomicBoolean();
    private final ThreadPoolExecutor worker=new ThreadPoolExecutor(1,1,30,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(QUEUE),r->{Thread t=new Thread(r,"BundleLens analysis");t.setDaemon(true);return t;});
    private javax.swing.Timer timer;

    @Override public void initialize(MontoyaApi api) {
        this.api=api;session=new Session(api);
        api.extension().setName("BundleLens");
        Runnable setup=()->{
            var swing=api.userInterface().swingUtils();
            ui=new Panel(this,swing==null?null:swing.suiteFrame());
            ui.markers.setText(session.analyzer.markers.display());
            api.userInterface().applyThemeToComponent(ui);
            timer=new javax.swing.Timer(650,e->refresh());timer.start();
        };
        try {
            if(SwingUtilities.isEventDispatchThread())setup.run();else SwingUtilities.invokeAndWait(setup);
        } catch(Exception e){throw new IllegalStateException("Unable to start BundleLens",e);}
        api.extension().registerUnloadingHandler(this::close);
        api.userInterface().registerSuiteTab("BundleLens",ui);
        api.userInterface().registerContextMenuItemsProvider(this);
        api.http().registerHttpHandler(this);
        api.logging().logToOutput("BundleLens 1.0.0 loaded. In-scope capture analysis only. No requests sent.");
    }
    private void close() {
        closed=true;worker.shutdownNow();session=null;
        SwingUtilities.invokeLater(()->{timer.stop();ui.markers.setText("");ui.update(new Index().snapshot(0));});
    }
    private boolean valid(Session s){return s!=null && !closed && session==s;}
    private void later(Session s,Runnable job){SwingUtilities.invokeLater(()->{if(valid(s))job.run();});}
    private boolean submit(Runnable job) {
        if(closed)return false;
        try {worker.execute(job);return true;}
        catch(RejectedExecutionException ex){return false;}
    }
    private void refresh() {
        Session s=session;
        if(!valid(s)||!s.dirty.get()||!refreshing.compareAndSet(false,true))return;
        if(!submit(()->{
            try {
                if(!valid(s))return;
                s.dirty.set(false);
                var snap=s.index.snapshot(s.skipped.get());
                later(s,()->ui.update(snap));
            } catch(RuntimeException ex) {later(s,()->ui.status.setText("Could not refresh the review. Reimport the affected captures."));}
            finally {refreshing.set(false);}
        }))refreshing.set(false);
    }

    @Override public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
        return RequestToBeSentAction.continueWith(r,r.annotations());
    }
    @Override public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
        Session s=session;
        try {
            if(valid(s) && watching && r.toolSource().isFromTool(ToolType.PROXY,ToolType.REPEATER,ToolType.SCANNER)) {
                Input in=copy(r.initiatingRequest(),r);
                if(in!=null && !submit(()->process(s,in)))s.skip();
            }
        } catch(RuntimeException | IOException ex) {if(valid(s))s.skip();}
        return ResponseReceivedAction.continueWith(r,r.annotations());
    }

    private static String get(HttpResponse r,String field) throws IOException {
        String v=r.headerValue(field);
        if(v==null)return "";
        if(v.length()>8192)throw new IOException("oversized header");
        return v.strip();
    }
    Input copy(HttpRequest request,HttpResponse response) throws IOException {
        if(request==null||response==null||!request.method().equals("GET")||response.statusCode()!=200||!request.isInScope())return null;
        URI u=Analyzer.web(request.url());
        if(!api.scope().isInScope(u.toString()))return null;
        String type=get(response,"Content-Type");
        Kind kind=Analyzer.kind(u,type);
        if(kind==null)return null;
        if(response.hasHeader("Content-Range") || get(response,"Content-Disposition").toLowerCase(Locale.ROOT).startsWith("attachment"))
            return null;
        String coding=get(response,"Content-Encoding").toLowerCase(Locale.ROOT);
        if(!Set.of("","identity","gzip","x-gzip","deflate").contains(coding))throw new IOException("encoding");
        int types=0,codings=0,lengths=0;
        for(var h:response.headers()) {
            if(h.name().equalsIgnoreCase("content-length"))lengths++;
            if(h.name().equalsIgnoreCase("content-encoding"))codings++;
            if(h.name().equalsIgnoreCase("content-type"))types++;
        }
        if(types>1||codings>1||lengths>1)throw new IOException("ambiguous response");
        var body=response.body();
        if(body==null||body.length()==0||body.length()>MAX_INPUT)throw new IOException("size");
        String length=get(response,"Content-Length");
        if(!length.isBlank() && (!length.matches("[0-9]{1,12}") || Long.parseLong(length)!=body.length()))throw new IOException("length");
        String map=get(response,"SourceMap");
        if(map.isBlank())map=get(response,"X-SourceMap");
        String charset="";
        for(String part:type.split(";")) {
            String[] v=part.split("=",2);
            if(v.length==2&&v[0].strip().equalsIgnoreCase("charset"))charset=v[1].strip().replace("\"","").toLowerCase(Locale.ROOT);
        }
        return new Input(u,kind,body.getBytes(),coding,get(response,"Cache-Control"),map,
                get(response,"X-Content-Type-Options").equalsIgnoreCase("nosniff"),charset,Instant.now());
    }
    private boolean process(Session s,Input input) {
        if(!valid(s)||input==null)return false;
        try {
            var c=s.analyzer.analyze(input);
            if(c==null||!valid(s))return false;
            s.index.add(c);s.dirty.set(true);return true;
        } catch(IOException | RuntimeException | StackOverflowError ex){s.skip();return false;}
    }
    @Override public List<Component> provideMenuItems(ContextMenuEvent event) {
        var selected=event.selectedRequestResponses();
        if(selected.isEmpty())selected=event.messageEditorRequestResponse()
                .map(e->List.of(e.requestResponse())).orElse(List.of());
        if(selected.isEmpty() || selected.size()>50)return List.of();
        List<HttpRequestResponse> group=List.copyOf(selected);
        if(group.stream().noneMatch(p->p.hasResponse() && p.request().isInScope()))return List.of();
        var review=new JMenuItem("BundleLens · Review selected captures");
        review.setEnabled(ui.load.isEnabled());
        review.addActionListener(e->importRows(group));
        return List.of(review);
    }
    @Override public void loadMap(){importRows(null);}
    private void importRows(List<HttpRequestResponse> selected) {
        Session s=session;
        if(!valid(s)||!ui.load.isEnabled())return;
        ui.load.setEnabled(false);
        ui.status.setText("Reading captured responses in scope. No network requests.");
        if(!submit(()->{
            int count=0;
            try {
                AtomicInteger nodes=new AtomicInteger();
                var pairs=selected!=null?selected:api.siteMap().requestResponses(node->valid(s)&&nodes.get()<LIMIT&&
                        api.scope().isInScope(node.url())&&nodes.incrementAndGet()<=LIMIT);
                int examined=0;
                for(var pair:pairs) {
                    if(!valid(s)||Thread.currentThread().isInterrupted()||examined++>=LIMIT) break;
                    try {
                        if(pair.hasResponse() && process(s,copy(pair.request(),pair.response())))count++;
                    } catch(RuntimeException|IOException ex){s.skip();}
                }
                String msg="Analyzed "+count+" eligible captures. "+(nodes.get()>=LIMIT?"Import limit reached. ":"")+"No requests sent.";
                later(s,()->ui.status.setText(msg));
            } catch(RuntimeException ex){later(s,()->ui.status.setText("Import unavailable. Review a selection in Proxy history instead."));}
            finally {later(s,()->{ui.load.setEnabled(true);refresh();});}
        })){ui.load.setEnabled(true);ui.status.setText("Queue busy. Retry after live traffic slows.");}
    }

    @Override public void watch(boolean enabled){watching=enabled;}
    @Override public void freeze() {
        Session s=session;
        if(!valid(s))return;
        ui.freeze.setEnabled(false);
        if(!submit(()->{
            if(!valid(s))return;
            s.index.freeze();s.dirty.set(true);
            later(s,()->{ui.status.setText("Baseline set. Capture scripts again to compare the builds.");refresh();});
        })) {ui.freeze.setEnabled(true);ui.status.setText("Queue busy. Baseline unchanged.");}
    }
    @Override public void clear() {
        if(closed)return;
        session=new Session(api);
        ui.markers.setText(session.analyzer.markers.display());
        ui.load.setEnabled(true);ui.export.setEnabled(true);ui.update(session.index.snapshot(0));
        ui.status.setText("BundleLens data cleared. Burp history and scope are unchanged.");
    }
    @Override public void export(Index.Snapshot data,Path file,boolean json) {
        Session s=session;
        ui.export.setEnabled(false);
        if(!submit(()->{
            try {
                if(!valid(s))return;
                String result=json?Export.json(data):Export.html(data);
                Path tmp=Files.createTempFile(file.toAbsolutePath().getParent(),".bundlelens-",".tmp");
                try {
                    Files.writeString(tmp,result,StandardCharsets.UTF_8);
                    if(valid(s))Files.move(tmp,file,StandardCopyOption.REPLACE_EXISTING);
                }finally{Files.deleteIfExists(tmp);}
                later(s,()->ui.status.setText("Saved all retained tables with report-local aliases. No code or URLs included."));
            }catch(IOException|RuntimeException ex){later(s,()->ui.status.setText("Unable to save report. Check the destination and permissions."));}
            finally {later(s,()->ui.export.setEnabled(true));}
        })) {ui.export.setEnabled(true);ui.status.setText("Queue busy. Report not saved.");}
    }
}
