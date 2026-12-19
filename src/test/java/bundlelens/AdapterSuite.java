package bundlelens;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Version;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.issues.*;
import burp.api.montoya.scanner.scancheck.*;
import burp.api.montoya.ui.editor.*;
import burp.api.montoya.extension.*;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.*;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.*;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import java.lang.reflect.Proxy;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.function.BooleanSupplier;
import javax.swing.SwingUtilities;
import static java.nio.charset.StandardCharsets.UTF_8;
import static bundlelens.Suite.*;

final class AdapterSuite {
    interface Stub {Object call(String method,Object[] args);}
    static <T>T stub(Class<T> t,Stub impl) {
        return t.cast(Proxy.newProxyInstance(t.getClassLoader(),new Class<?>[]{t},
                (o,m,a)->impl.call(m.getName(),a==null?new Object[0]:a)));
    }
    private static final AtomicBoolean allowed=new AtomicBoolean(true);
    private static HttpRequestToBeSent request(String path,String verb){
        return stub(HttpRequestToBeSent.class,(m,a)->switch(m){
            case "method" -> verb;
            case "isInScope" -> allowed.get();
            case "url" -> ORIGIN+path;
            case "headerValue","headers","body" -> throw new AssertionError("Request credentials or body accessed");
            default -> null;
        });
    }
    private static HttpResponseReceived response(HttpRequest request,int status,Map<String,String> fields,String text){
        byte[] data=text.getBytes(UTF_8);
        var headers=fields.entrySet().stream().map(e->stub(HttpHeader.class,(n,b)->n.equals("name")?e.getKey():e.getValue())).toList();
        ByteArray body=stub(ByteArray.class,(m,a)->switch(m){
            case "length" -> data.length;case "getBytes" -> data;default -> null;
        });
        return stub(HttpResponseReceived.class,(m,a)->switch(m){
            case "initiatingRequest" -> request;
            case "statusCode" -> (short)status;
            case "body" -> body;
            case "headers" -> headers;
            case "headerValue" -> fields.get(a[0]);
            case "hasHeader" -> fields.containsKey(a[0]);
            case "toolSource" -> stub(ToolSource.class,(n,b)->n.equals("isFromTool"));
            default -> null;
        });
    }
    private static HttpRequestResponse pair(HttpRequest q,HttpResponse r){
        return stub(HttpRequestResponse.class,(m,a)->switch(m){
            case "request" -> q;case "response" -> r;case "hasResponse" -> r!=null;default -> null;
        });
    }
    static void waitFor(BooleanSupplier condition,String name)throws Exception {
        long end=System.nanoTime()+6_000_000_000L;
        AtomicBoolean done=new AtomicBoolean();
        while(!done.get() && System.nanoTime()<end){
            SwingUtilities.invokeAndWait(()->done.set(condition.getAsBoolean()));
            if(!done.get())Thread.sleep(30);
        }
        ok(done.get(),name);
    }
    static UserInterface testUi(){return stub(UserInterface.class,(m,a)->editor(a));}
    private static RawEditor editor(Object[] params) {
        if(!Set.of((EditorOptions[])params[0]).contains(EditorOptions.READ_ONLY))throw new AssertionError("editor mode");
        var bytes=new AtomicReference<ByteArray>();
        var panel=new javax.swing.JPanel();
        return stub(RawEditor.class,(m,a)->switch(m){
            case "uiComponent" -> panel;
            case "setContents" -> {bytes.set((ByteArray)a[0]);yield null;}
            case "getContents" -> bytes.get();
            case "setCaretPosition" -> null;
            default -> throw new AssertionError(m);
        });
    }
    private static AuditIssue issue(Object[] args) {
        return stub(AuditIssue.class,(m,a)->switch(m){
            case "name" -> args[0];case "detail" -> args[1];case "remediation" -> args[2];
            case "baseUrl" -> args[3];case "severity" -> args[4];case "confidence" -> args[5];
            case "requestResponses" -> args[9];
            default -> throw new AssertionError(m);
        });
    }
    static void run()throws Exception {
        var p=new BundleLens();
        var tab=new AtomicReference<Panel>();
        var unload=new AtomicReference<ExtensionUnloadingHandler>();
        var forbidden=new AtomicInteger();
        var q=request("app.js","GET");
        var fields=Map.of("Content-Type","text/javascript; charset=UTF-8","Content-Length",String.valueOf(BANNER.getBytes(UTF_8).length));
        var r=response(q,200,fields,BANNER);
        var doc=request("home","GET");
        var html=response(doc,200,Map.of("Content-Type","text/html"),tag("/app.js",hash(384,BANNER)));
        var history=List.of(pair(q,r),pair(doc,html));
        var read=new AtomicInteger();
        var retained=new AtomicInteger();
        var huge=new AtomicBoolean();
        var failImport=new AtomicBoolean();
        var siteMap=stub(SiteMap.class,(m,a)->{
            if(failImport.get())throw new IllegalStateException("PRIVATE-IMPORT");
            SiteMapFilter filter=(SiteMapFilter)a[0];
            for(int i=0;i<(huge.get()?1600:history.size());i++) {
                var captured=huge.get()?pair(q,null):history.get(i);
                var node=stub(SiteMapNode.class,(n,b)->switch(n){
                    case "url" -> ORIGIN;
                    case "requestResponse" -> {read.incrementAndGet();yield captured;}
                    default -> throw new AssertionError(n);
                });
                if(filter.matches(node))retained.incrementAndGet();
            }
            return List.of();
        });
        var editors=new AtomicInteger();
        var name=new AtomicReference<String>();
        var ui=stub(UserInterface.class,(m,a)->{
            if(m.equals("registerSuiteTab"))tab.set((Panel)a[1]);
            if(m.equals("createRawEditor")){editors.incrementAndGet();return editor(a);}
            return null;
        });
        var ext=stub(Extension.class,(m,a)->{
            if(m.equals("registerUnloadingHandler"))unload.set((ExtensionUnloadingHandler)a[0]);
            if(m.equals("setName"))name.set((String)a[0]);
            return null;
        });
        var http=stub(Http.class,(m,a)->{
            if(!m.equals("registerHttpHandler")){forbidden.incrementAndGet();throw new AssertionError("Unexpected network call");}
            return null;
        });
        var scope=stub(Scope.class,(m,a)->m.equals("isInScope")&&allowed.get()&&a[0].toString().startsWith(ORIGIN));
        var registered=new AtomicReference<PassiveScanCheck>();
        var scanner=stub(Scanner.class,(m,a)->{
            ok(m.equals("registerPassiveScanCheck")&&a[1]==ScanCheckType.PER_REQUEST,"per-request passive check");
            registered.set((PassiveScanCheck)a[0]);return null;
        });
        var edition=new AtomicReference<>(BurpSuiteEdition.COMMUNITY_EDITION);
        var version=stub(Version.class,(m,a)->edition.get());
        var suite=stub(BurpSuite.class,(m,a)->version);
        var errors=new java.util.concurrent.CopyOnWriteArrayList<Throwable>();
        var logging=stub(Logging.class,(m,a)->{
            if(m.equals("logToError"))errors.add((Throwable)a[0]);return null;
        });
        var api=stub(MontoyaApi.class,(m,a)->switch(m){
            case "scanner" -> scanner;
            case "burpSuite" -> suite;
            case "extension" -> ext;case "userInterface" -> ui;case "siteMap" -> siteMap;
            case "http" -> http; case "logging" -> logging;case "scope" -> scope;
            default -> throw new AssertionError(m);
        });
        var old=ObjectFactoryLocator.FACTORY;
        try {
            ObjectFactoryLocator.FACTORY=stub(MontoyaObjectFactory.class,(m,a)->switch(m) {
                case "byteArray" -> stub(ByteArray.class,(n,b)->a[0]);
                case "auditIssue" -> issue(a);
                case "auditResult" -> stub(AuditResult.class,(n,b)->a[0]);
                case "requestResult" -> stub(RequestToBeSentAction.class,(n,b)->a[0]);
                case "responseResult" -> stub(ResponseReceivedAction.class,(n,b)->a[0]);
                default -> throw new AssertionError(m);
            });
            Suite.changes();
            var community=new BundleLens();
            community.initialize(api);
            ok(tab.get()!=null && registered.get()==null && editors.get()==8,"Community tab without Scanner");
            unload.getAndSet(null).extensionUnloaded();
            SwingUtilities.invokeAndWait(()->{});
            tab.set(null);editors.set(0);
            edition.set(BurpSuiteEdition.PROFESSIONAL);
            p.initialize(api);
            ok(editors.get()==8 && name.get().equals("BundleLens – JavaScript Integrity Review"),"native detail editors and name");
            ok(registered.get()==p && name.get().equals(p.checkName()),"Professional scan check registered");
            Panel panel=tab.get();
            ok(panel!=null && unload.get()!=null,"registered UI and unload");
            ok(p.handleHttpRequestToBeSent(q).request()==q,"pass through GET");
            ok(p.handleHttpResponseReceived(r).response()==r,"pass through JS");
            waitFor(()->panel.totals.getText().contains("Bundles   1"),"live processing");
            ok(p.copy(request("app.js","POST"),r)==null,"POST ignored");
            ok(p.copy(q,response(q,206,fields,BANNER))==null,"partial response ignored");
            ok(p.copy(q,response(q,200,Map.of("Content-Type","text/javascript","Content-Range","bytes 0-1/2"),BANNER))==null,"range ignored");
            ok(p.copy(q,response(q,200,Map.of("Content-Type","text/javascript","Content-Disposition","attachment"),BANNER))==null,"attachment ignored");
            rejected(()->p.copy(q,response(q,200,fields,"short")),"body length mismatch");
            rejected(()->p.copy(q,response(q,200,Map.of("Content-Type","text/javascript","Content-Encoding","br"),"BR")),"unknown encoding");
            allowed.set(false);
            ok(p.copy(q,r)==null,"scope checked");
            var event=stub(ContextMenuEvent.class,(m,a)->history);
            SwingUtilities.invokeAndWait(()->{
                ok(p.provideMenuItems(event).isEmpty(),"out of scope menu");
                allowed.set(true);
                ok(p.provideMenuItems(event).size()==1,"in scope menu");
                panel.load.doClick();
            });
            waitFor(()->panel.totals.getText().contains("matches   1 / 1"),"offline site map correlation");
            ok(read.get()==2 && retained.get()==0,"no pairs accumulated during site map scan");
            huge.set(true);read.set(0);
            SwingUtilities.invokeAndWait(()->panel.load.doClick());
            waitFor(()->panel.load.isEnabled()&&panel.status.getText().contains("Import limit"),"site map limit");
            ok(read.get()==1500 && retained.get()==0,"large map caps reads with no retained collection");
            huge.set(false);
            SwingUtilities.invokeAndWait(()->panel.freeze.doClick());
            waitFor(()->panel.baseline.getText().startsWith("Baseline"),"pin baseline");
            passive(registered.get(),panel);
            ok(errors.isEmpty(),"no diagnostics on normal inputs");
            failImport.set(true);
            SwingUtilities.invokeAndWait(()->panel.load.doClick());
            waitFor(()->panel.load.isEnabled()&&panel.status.getText().contains("Import unavailable"),"import failure restores controls");
            ok(errors.size()==1&&errors.get(0).getStackTrace().length>0&&!errors.get(0).toString().contains("PRIVATE-IMPORT"),
                    "import stack trace omits raw exception message");
            var directory=java.nio.file.Files.createTempDirectory("bundlelens-test");
            try {
                SwingUtilities.invokeAndWait(()->p.export(new Index().snapshot(0),directory.resolve("absent/PRIVATE.json"),true));
                waitFor(()->panel.export.isEnabled()&&panel.status.getText().contains("Unable to save"),"export error");
                ok(errors.size()==2 && !errors.get(1).toString().contains("PRIVATE"),"no path in export diagnostic");
            }finally{java.nio.file.Files.delete(directory);}
            p.handleHttpResponseReceived(response(q,200,fields,"short"));
            waitFor(()->errors.size()==3,"parser failure reported to Burp");
            ok(errors.get(2).getMessage().contains("analysis"),"background stack trace identified");
            p.diagnostic("analysis",new java.io.IOException("PRIVATE"));
            ok(errors.size()==3,"rate limit repeated exception class");
            p.diagnostic("test",new IllegalStateException("PRIVATE",new IllegalArgumentException("DO_NOT_EXPORT")));
            var nested=errors.get(3).getCause();
            ok(nested.getStackTrace().length>0 && !nested.toString().contains("DO_NOT_EXPORT"),"cause stack retained without message");
            SwingUtilities.invokeAndWait(()->{
                String previous=panel.markers.getText();
                p.clear();
                ok(previous.startsWith("BLTEST_")&&!previous.equals(panel.markers.getText()),"markers rotate on clear");
                ok(panel.totals.getText().contains("Bundles   0"),"clear rows");
                panel.watch.doClick();
            });
            p.handleHttpResponseReceived(r);
            ok(p.doCheck(history.get(0)).auditIssues().isEmpty(),"paused passive audit");
            ok(forbidden.get()==0,"no network operations");
        } finally {
            if(unload.get()!=null)unload.get().extensionUnloaded();
            SwingUtilities.invokeAndWait(()->{});
            ObjectFactoryLocator.FACTORY=old;
        }
    }

    static HttpRequestResponse captured(String path,String type,String body) {
        var q=request(path,"GET");return pair(q,response(q,200,Map.of("Content-Type",type),body));
    }
    static void passive(PassiveScanCheck scanner,Panel panel)throws Exception {
        ok(scanner.doCheck(pair(request("missing","GET"),null)).auditIssues().isEmpty(),"no response");
        var map=captured("app.js.map?version=PRIVATE","application/json",MAP);
        allowed.set(false);
        ok(scanner.doCheck(map).auditIssues().isEmpty(),"scanner respects scope");
        allowed.set(true);
        var reported=scanner.doCheck(map).auditIssues();
        ok(reported.size()==1 && reported.get(0).name().contains("Source map"),"embedded map summary");
        AuditIssue first=reported.get(0);
        ok(first.severity()==AuditIssueSeverity.INFORMATION && first.confidence()==AuditIssueConfidence.FIRM
                && first.requestResponses().get(0)==map,"informational evidence");
        ok(!first.detail().contains("PRIVATE")&&!first.baseUrl().contains("?"),"sanitized description");
        ok(scanner.consolidateIssues(first,scanner.doCheck(map).auditIssues().get(0))==ConsolidationAction.KEEP_EXISTING,"deduplicate");
        var variant=scanner.doCheck(captured("app.js.map?version=2","application/json",MAP)).auditIssues().get(0);
        ok(scanner.consolidateIssues(first,variant)==ConsolidationAction.KEEP_BOTH,"preserve distinct queries");
        var marker=new AtomicReference<String>();
        SwingUtilities.invokeAndWait(()->marker.set(panel.markers.getText().lines().findFirst().orElseThrow()));
        var hit=scanner.doCheck(captured("fixture.js","text/javascript",marker.get())).auditIssues();
        ok(hit.size()==1&&!hit.get(0).detail().contains(marker.get()),"synthetic marker hidden");
        ok(scanner.consolidateIssues(first,hit.get(0))==ConsolidationAction.KEEP_BOTH,"distinct issue type");
        var page=captured("staging","text/html",tag("/new.js?v=1",hash(384,BANNER)));
        ok(scanner.doCheck(page).auditIssues().isEmpty(),"unseen script excluded");
        ok(scanner.doCheck(captured("new.js?v=2","text/javascript","v2")).auditIssues().isEmpty(),"query isolation");
        var changed=captured("new.js?v=1","text/javascript","different build");
        var compared=scanner.doCheck(changed).auditIssues();
        ok(compared.size()==1&&compared.get(0).name().contains("integrity"),"script after page");
        ok(scanner.doCheck(page).auditIssues().size()==1,"page after script");
        var correct=captured("new.js?v=1","text/javascript",BANNER);
        ok(scanner.doCheck(correct).auditIssues().isEmpty() && scanner.doCheck(page).auditIssues().isEmpty(),"mixed versions suppressed");
        ok(scanner.doCheck(captured("p","text/html",tag("/new.js?v=1","sha512-invalid"))).auditIssues().isEmpty(),"unsupported metadata excluded");
    }
}
