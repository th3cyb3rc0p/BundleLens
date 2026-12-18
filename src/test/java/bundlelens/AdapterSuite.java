package bundlelens;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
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
    private static void waitFor(BooleanSupplier condition,String name)throws Exception {
        long end=System.nanoTime()+6_000_000_000L;
        AtomicBoolean done=new AtomicBoolean();
        while(!done.get() && System.nanoTime()<end){
            SwingUtilities.invokeAndWait(()->done.set(condition.getAsBoolean()));
            if(!done.get())Thread.sleep(30);
        }
        ok(done.get(),name);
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
        var node=stub(SiteMapNode.class,(m,a)->ORIGIN);
        var siteMap=stub(SiteMap.class,(m,a)->((SiteMapFilter)a[0]).matches(node)?history:List.of());
        var ui=stub(UserInterface.class,(m,a)->{
            if(m.equals("registerSuiteTab"))tab.set((Panel)a[1]);
            return null;
        });
        var ext=stub(Extension.class,(m,a)->{
            if(m.equals("registerUnloadingHandler"))unload.set((ExtensionUnloadingHandler)a[0]);
            return null;
        });
        var http=stub(Http.class,(m,a)->{
            if(!m.equals("registerHttpHandler")){forbidden.incrementAndGet();throw new AssertionError("Unexpected network call");}
            return null;
        });
        var scope=stub(Scope.class,(m,a)->m.equals("isInScope")&&allowed.get()&&a[0].toString().startsWith(ORIGIN));
        var api=stub(MontoyaApi.class,(m,a)->switch(m){
            case "extension" -> ext;case "userInterface" -> ui;case "siteMap" -> siteMap;
            case "http" -> http; case "logging" -> stub(Logging.class,(n,b)->null);case "scope" -> scope;
            default -> throw new AssertionError(m);
        });
        var old=ObjectFactoryLocator.FACTORY;
        try {
            ObjectFactoryLocator.FACTORY=stub(MontoyaObjectFactory.class,(m,a)->switch(m) {
                case "requestResult" -> stub(RequestToBeSentAction.class,(n,b)->a[0]);
                case "responseResult" -> stub(ResponseReceivedAction.class,(n,b)->a[0]);
                default -> throw new AssertionError(m);
            });
            p.initialize(api);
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
            SwingUtilities.invokeAndWait(()->panel.freeze.doClick());
            waitFor(()->panel.baseline.getText().startsWith("Baseline"),"pin baseline");
            SwingUtilities.invokeAndWait(()->{
                String previous=panel.markers.getText();
                p.clear();
                ok(previous.startsWith("BLTEST_")&&!previous.equals(panel.markers.getText()),"markers rotate on clear");
                ok(panel.totals.getText().contains("Bundles   0"),"clear rows");
                panel.watch.doClick();
            });
            p.handleHttpResponseReceived(r);
            ok(forbidden.get()==0,"no network operations");
        } finally {
            if(unload.get()!=null)unload.get().extensionUnloaded();
            SwingUtilities.invokeAndWait(()->{});
            ObjectFactoryLocator.FACTORY=old;
        }
    }
}
