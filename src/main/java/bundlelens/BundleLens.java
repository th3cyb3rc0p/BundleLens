package bundlelens;

import burp.api.montoya.*;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import java.util.regex.Pattern;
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
public final class BundleLens implements BurpExtension,PassiveScanCheck,HttpHandler,ContextMenuItemsProvider,Panel.Actions {
    private static final String NAME="BundleLens – JavaScript Integrity Review";
    private static final int LIMIT=1500, QUEUE=8;
    private static final Pattern LENGTH=Pattern.compile("[0-9]{1,12}");
    private static final Pattern PARAMETERS=Pattern.compile(";");
    private static final Pattern ASSIGNMENT=Pattern.compile("=");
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
    private final Map<String,Long> recentDiagnostics=new LinkedHashMap<>();

    @Override public void initialize(MontoyaApi api) {
        this.api=api;session=new Session(api);
        api.extension().setName(NAME);
        Runnable setup=()->{
            var swing=api.userInterface().swingUtils();
            ui=new Panel(this,swing==null?null:swing.suiteFrame(),api.userInterface());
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
        if(api.burpSuite().version().edition()==BurpSuiteEdition.PROFESSIONAL)
            api.scanner().registerPassiveScanCheck(this,ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(this);
        api.logging().logToOutput("BundleLens 1.0.1 loaded. In-scope capture analysis only. No requests sent.");
    }
    private void close() {
        closed=true;worker.shutdownNow();session=null;
        SwingUtilities.invokeLater(()->{timer.stop();ui.markers.setText("");ui.dispose();});
    }
    // Exception messages can contain URLs, file paths or parsed response text.
    @Override public void diagnostic(String stage,Throwable failure) {
        if(closed)return;
        // Avoid flooding the Burp UI on a long run of identically malformed responses.
        String kind=stage+" / "+failure.getClass().getName();
        synchronized(recentDiagnostics) {
            long now=System.nanoTime();
            Long last=recentDiagnostics.get(kind);
            if(last!=null && now-last<TimeUnit.SECONDS.toNanos(30))return;
            recentDiagnostics.put(kind,now);
            if(recentDiagnostics.size()>64)recentDiagnostics.remove(recentDiagnostics.keySet().iterator().next());
        }
        var safe=new RuntimeException("BundleLens "+stage+" ("+failure.getClass().getName()+")");
        safe.setStackTrace(failure.getStackTrace());
        Throwable tail=safe;
        Set<Throwable> visited=Collections.newSetFromMap(new IdentityHashMap<>());
        visited.add(failure);
        for(Throwable cause=failure.getCause();cause!=null && visited.add(cause);cause=cause.getCause()) {
            var nested=new RuntimeException(cause.getClass().getName());
            nested.setStackTrace(cause.getStackTrace());
            tail.initCause(nested);
            tail=nested;
        }
        api.logging().logToError(safe);
    }
    private boolean valid(Session s){return s!=null && !closed && session==s;}
    private void later(Session s,Runnable job){SwingUtilities.invokeLater(()->{if(valid(s))job.run();});}
    private boolean submit(Runnable job) {
        if(closed)return false;
        try {
            worker.execute(()->{
                try {job.run();}
                catch(RuntimeException | StackOverflowError ex){diagnostic("worker",ex);}
            });
            return true;
        }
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
            } catch(RuntimeException ex) {diagnostic("refresh",ex);later(s,()->ui.status.setText("Could not refresh the review. Reimport the affected captures."));}
            finally {refreshing.set(false);}
        }))refreshing.set(false);
    }

    @Override public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
        return RequestToBeSentAction.continueWith(r,r.annotations());
    }
    @Override public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
        Session s=session;
        try {
            if(valid(s) && watching && r.toolSource().isFromTool(ToolType.PROXY,ToolType.REPEATER)
                    && r.statusCode()==200 && r.initiatingRequest().isInScope()) {
                if(!submit(()->{if(watching)process(s,r.initiatingRequest(),r);}))s.skip();
            }
        } catch(RuntimeException ex) {if(valid(s)){s.skip();diagnostic("capture",ex);}}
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
        if(!length.isBlank() && (!LENGTH.matcher(length).matches() || Long.parseLong(length)!=body.length()))throw new IOException("length");
        String map=get(response,"SourceMap");
        if(map.isBlank())map=get(response,"X-SourceMap");
        String charset="";
        for(String part:PARAMETERS.split(type)) {
            String[] v=ASSIGNMENT.split(part,2);
            if(v.length==2&&v[0].strip().equalsIgnoreCase("charset"))charset=v[1].strip().replace("\"","").toLowerCase(Locale.ROOT);
        }
        return new Input(u,kind,body.getBytes(),coding,get(response,"Cache-Control"),map,
                get(response,"X-Content-Type-Options").equalsIgnoreCase("nosniff"),charset,Instant.now());
    }
    private boolean process(Session s,HttpRequest request,HttpResponse response) {
        if(!valid(s))return false;
        try {
            Input input=copy(request,response);
            if(input==null || !valid(s))return false;
            var c=s.analyzer.analyze(input);
            if(c==null||!valid(s))return false;
            s.index.add(c);s.dirty.set(true);return true;
        } catch(IOException | RuntimeException | StackOverflowError ex) {
            s.skip();diagnostic("analysis",ex);return false;
        }
    }
    @Override public String checkName(){return NAME;}

    /** Burp schedules this per request. Only retained summaries and the supplied response participate. */
    @Override public AuditResult doCheck(HttpRequestResponse pair) {
        Session s=session;
        if(!valid(s)||!watching||pair==null||!pair.hasResponse())return AuditResult.auditResult(List.of());
        try {
            Input in=copy(pair.request(),pair.response());
            if(in==null)return AuditResult.auditResult(List.of());
            Capture capture=s.analyzer.analyze(in);
            if(capture==null||!valid(s)||!watching)return AuditResult.auditResult(List.of());
            boolean differs=s.index.addAndCompare(capture);
            s.dirty.set(true);
            String base=origin(in.uri())+(in.uri().getRawPath().isEmpty()?"/":in.uri().getRawPath());
            List<AuditIssue> issues=new ArrayList<>();
            if(differs)issues.add(observation(pair,base,"Script integrity differs across captures",
                    "A supported integrity declaration differs from all retained versions for the exact script URL. "
                    +"This comparison spans captures and can reflect different deployments or cached resources.",
                    "Compare the page and script from a single deployment with the trusted release."));
            MapSummary map=capture.script()==null?capture.map():capture.script().map().inline();
            if(map!=null&&map.embedded()>0)issues.add(observation(pair,base,"Source map with embedded entries",
                    "A version 3 source map contains string entries in sourcesContent. Entries can be empty or intentional.",
                    "Review whether this build should include original source content."));
            if(!capture.hits().isEmpty())issues.add(observation(pair,base,"Synthetic test marker observed",
                    "A generated BundleLens test marker appeared in this response or its supported inline map.",
                    "Check whether the staging fixture was intended to appear in browser data."));
            if(valid(s)&&watching)return AuditResult.auditResult(issues);
        } catch(IOException | RuntimeException | StackOverflowError ex) {
            s.skip();diagnostic("passive audit",ex);
        }
        return AuditResult.auditResult(List.of());
    }
    private static AuditIssue observation(HttpRequestResponse pair,String base,String name,String detail,String fix) {
        return AuditIssue.auditIssue("BundleLens · "+name,detail,fix,base,
                AuditIssueSeverity.INFORMATION,AuditIssueConfidence.FIRM,
                "A passive build observation requires context from the application owner.",
                "Verify the intended release and delivery policy.",AuditIssueSeverity.INFORMATION,List.of(pair));
    }
    @Override public ConsolidationAction consolidateIssues(AuditIssue old,AuditIssue next) {
        if(!old.name().equals(next.name()) || !old.baseUrl().equals(next.baseUrl()))
            return ConsolidationAction.KEEP_BOTH;
        // The base URL omits queries. Compare the original URLs transiently to keep variants separate.
        var a=old.requestResponses();
        var b=next.requestResponses();
        return !a.isEmpty()&&!b.isEmpty()&&a.get(0).request().url().equals(b.get(0).request().url())
                ? ConsolidationAction.KEEP_EXISTING:ConsolidationAction.KEEP_BOTH;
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
            var count=new AtomicInteger();
            var nodes=new AtomicInteger();
            try {
                if(selected!=null) {
                    for(var pair:selected) {
                        if(!valid(s)||Thread.currentThread().isInterrupted())break;
                        importPair(s,pair,count);
                    }
                } else {
                    // Montoya returns a list of matching pairs. Consume each node immediately
                    // and always return false so Burp never accumulates a result collection.
                    api.siteMap().requestResponses(node->{
                        if(!valid(s)||nodes.get()>=LIMIT||Thread.currentThread().isInterrupted())return false;
                        try {
                            if(api.scope().isInScope(node.url())&&nodes.incrementAndGet()<=LIMIT)
                                importPair(s,node.requestResponse(),count);
                        } catch(RuntimeException ex){s.skip();diagnostic("site map node",ex);}
                        return false;
                    });
                }
                String msg="Analyzed "+count.get()+" eligible captures. "+(nodes.get()>=LIMIT?"Import limit reached. ":"")+"No requests sent.";
                later(s,()->ui.status.setText(msg));
            } catch(RuntimeException ex){
                diagnostic("import",ex);
                later(s,()->ui.status.setText("Import unavailable. Review a selection in Proxy history instead."));
            }
            finally {later(s,()->{ui.load.setEnabled(true);refresh();});}
        })){ui.load.setEnabled(true);ui.status.setText("Queue busy. Retry after live traffic slows.");}
    }

    private void importPair(Session s,HttpRequestResponse pair,AtomicInteger count) {
        if(pair!=null&&pair.hasResponse()&&process(s,pair.request(),pair.response()))count.incrementAndGet();
    }
    @Override public void watch(boolean enabled){watching=enabled;}
    @Override public void freeze() {
        Session s=session;
        if(!valid(s))return;
        ui.freeze.setEnabled(false);
        if(!submit(()->{
            if(!valid(s))return;
            try {
                s.index.freeze();s.dirty.set(true);
                later(s,()->{ui.status.setText("Baseline set. Capture scripts again to compare the builds.");refresh();});
            } catch(RuntimeException ex) {
                diagnostic("baseline",ex);
                later(s,()->{ui.freeze.setEnabled(true);ui.status.setText("Could not set the baseline. See the error log.");});
            }
        })) {ui.freeze.setEnabled(true);ui.status.setText("Queue busy. Baseline unchanged.");}
    }
    @Override public void clear() {
        if(closed)return;
        worker.getQueue().clear();refreshing.set(false);
        session=new Session(api);
        ui.markers.setText(session.analyzer.markers.display());
        ui.load.setEnabled(true);ui.export.setEnabled(true);ui.update(session.index.snapshot(0));
        ui.status.setText("Session cleared. Burp history, issues and scope are unchanged.");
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
            }catch(IOException|RuntimeException ex){diagnostic("export",ex);later(s,()->ui.status.setText("Unable to save report. Check the destination and permissions."));}
            finally {later(s,()->ui.export.setEnabled(true));}
        })) {ui.export.setEnabled(true);ui.status.setText("Queue busy. Report not saved.");}
    }
}
