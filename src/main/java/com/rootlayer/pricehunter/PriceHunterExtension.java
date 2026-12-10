package com.rootlayer.pricehunter;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import com.google.gson.*;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.net.URI;
import java.util.*;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class PriceHunterExtension implements BurpExtension, ContextMenuItemsProvider {

    private MontoyaApi api;
    private DefaultTableModel tableModel;
    private JTable table;
    private HttpRequestEditor requestEditor;
    private HttpResponseEditor responseEditor;
    private JSpinner delaySpinner;
    private JLabel statusLabel;

    private final List<LogEntry> logEntries = Collections.synchronizedList(new ArrayList<>());
    private final List<Future<?>> activeTasks = Collections.synchronizedList(new ArrayList<>());
    private final ExecutorService executor = Executors.newFixedThreadPool(4);
    private final AtomicBoolean unloaded = new AtomicBoolean(false);
    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

    private static final List<String> PRICE_KEYWORDS = Arrays.asList(
            "price", "amount", "total", "cost", "fee", "discount", "payable"
    );
    private static final List<String> QTY_KEYWORDS = Arrays.asList(
            "qty", "quantity", "count"
    );
    private static final List<Object> PRICE_PAYLOADS = Arrays.asList(1, 0.01, 0, -100);
    private static final List<Object> QTY_PAYLOADS = Arrays.asList(0, -1, -100, 0.01);
    private static final List<String> INJECTION_PARAMS = Arrays.asList("price", "amount", "total");

    private static class LogEntry {
        final HttpRequest request;
        final HttpResponse response;

        LogEntry(HttpRequest request, HttpResponse response) {
            this.request = request;
            this.response = response;
        }
    }

    private static class TestCase {
        final HttpRequest tampered;
        final String url;
        final String mode;
        final String fmt;
        final String paramName;
        final String payload;
        final int baseLength;

        TestCase(HttpRequest tampered, String url, String mode, String fmt, String paramName, String payload, int baseLength) {
            this.tampered = tampered;
            this.url = url;
            this.mode = mode;
            this.fmt = fmt;
            this.paramName = paramName;
            this.payload = payload;
            this.baseLength = baseLength;
        }
    }

    private static class RedirectResult {
        final HttpResponse finalResponse;
        final String statusChain;

        RedirectResult(HttpResponse finalResponse, String statusChain) {
            this.finalResponse = finalResponse;
            this.statusChain = statusChain;
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("Price Manipulation Hunter");

        SwingUtilities.invokeLater(() -> {
            JPanel mainPanel = buildUi();
            api.userInterface().registerSuiteTab("Price Hunter", mainPanel);
        });

        api.userInterface().registerContextMenuItemsProvider(this);
        api.extension().registerUnloadingHandler(() -> {
            unloaded.set(true);
            cancelActiveTasks();
            executor.shutdownNow();
        });
        api.logging().logToOutput("[+] Price Manipulation Hunter Loaded Successfully!");
    }

    private void cancelActiveTasks() {
        synchronized (activeTasks) {
            for (Future<?> f : activeTasks) {
                f.cancel(true);
            }
            activeTasks.clear();
        }
    }

    private JPanel buildUi() {
        JPanel mainPanel = new JPanel(new BorderLayout());

        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));

        JPanel controlsLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        controlsLeft.add(new JLabel("Request Delay (ms):"));
        delaySpinner = new JSpinner(new SpinnerNumberModel(150, 0, 10000, 25));
        delaySpinner.setToolTipText("Delay between mutated HTTP requests in milliseconds (0 = no delay)");
        controlsLeft.add(delaySpinner);

        JButton stopBtn = new JButton("Stop Active Scans");
        stopBtn.addActionListener(e -> {
            cancelActiveTasks();
            updateStatus("Status: Stopped by user.");
        });
        controlsLeft.add(stopBtn);

        statusLabel = new JLabel("Status: Ready");
        statusLabel.setFont(new Font("SansSerif", Font.BOLD, 12));

        topPanel.add(controlsLeft, BorderLayout.WEST);
        topPanel.add(statusLabel, BorderLayout.EAST);
        mainPanel.add(topPanel, BorderLayout.NORTH);

        String[] columns = {"Target URL", "Mode", "Format", "Parameter", "Payload", "Status (Final)", "Length (Base)", "Verdict"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };

        table = new JTable(tableModel);
        table.setFont(new Font("SansSerif", Font.PLAIN, 12));
        table.setRowHeight(24);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int row = table.getSelectedRow();
                if (row >= 0 && row < logEntries.size()) {
                    LogEntry entry = logEntries.get(row);
                    requestEditor.setRequest(entry.request);
                    if (entry.response != null) {
                        responseEditor.setResponse(entry.response);
                    }
                }
            }
        });

        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        JSplitPane viewerSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        JTabbedPane reqTabs = new JTabbedPane();
        reqTabs.addTab("Tampered Request", requestEditor.uiComponent());
        JTabbedPane respTabs = new JTabbedPane();
        respTabs.addTab("Final Response (Followed)", responseEditor.uiComponent());

        viewerSplit.setLeftComponent(reqTabs);
        viewerSplit.setRightComponent(respTabs);
        viewerSplit.setResizeWeight(0.5);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        mainSplit.setTopComponent(new JScrollPane(table));
        mainSplit.setBottomComponent(viewerSplit);
        mainSplit.setResizeWeight(0.45);

        mainPanel.add(mainSplit, BorderLayout.CENTER);

        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton clearBtn = new JButton("Clear Results");
        clearBtn.addActionListener(e -> {
            tableModel.setRowCount(0);
            logEntries.clear();
            requestEditor.setRequest(HttpRequest.httpRequest());
            responseEditor.setResponse(HttpResponse.httpResponse());
            updateStatus("Status: Ready");
        });
        bottomPanel.add(clearBtn);
        mainPanel.add(bottomPanel, BorderLayout.SOUTH);

        return mainPanel;
    }

    private void updateStatus(String text) {
        if (unloaded.get() || statusLabel == null) return;
        SwingUtilities.invokeLater(() -> statusLabel.setText(text));
    }

    private int getConfiguredDelayMs() {
        if (delaySpinner == null) return 150;
        Object val = delaySpinner.getValue();
        return (val instanceof Number) ? Math.max(0, ((Number) val).intValue()) : 150;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> targets = new ArrayList<>();
        if (event.messageEditorRequestResponse().isPresent()) {
            targets.add(event.messageEditorRequestResponse().get().requestResponse());
        } else if (!event.selectedRequestResponses().isEmpty()) {
            targets.addAll(event.selectedRequestResponses());
        }

        if (targets.isEmpty()) {
            return Collections.emptyList();
        }

        JMenuItem menuItem = new JMenuItem("Hunt Price Manipulation");
        menuItem.addActionListener(e -> {
            if (unloaded.get() || executor.isShutdown()) return;
            Future<?> future = executor.submit(() -> analyzeTargets(targets));
            activeTasks.add(future);
        });
        return Collections.singletonList(menuItem);
    }

    private void analyzeTargets(List<HttpRequestResponse> targets) {
        try {
            updateStatus("Status: Sending baseline request(s)...");
            List<TestCase> queue = new ArrayList<>();

            for (HttpRequestResponse item : targets) {
                if (unloaded.get() || Thread.currentThread().isInterrupted()) return;

                HttpRequest baseRequest = item.request();
                if (baseRequest == null) continue;

                RedirectResult baseline = sendWithRedirect(baseRequest, 3);
                if (baseline == null || baseline.finalResponse == null) continue;

                int baseLength = baseline.finalResponse.toByteArray().length();
                String url = baseRequest.url();
                String contentType = baseRequest.headerValue("Content-Type");
                String bodyStr = baseRequest.bodyToString();

                if (contentType != null && contentType.toLowerCase().contains("application/json") && !bodyStr.trim().isEmpty()) {
                    collectJsonTestCases(baseRequest, url, bodyStr, baseLength, queue);
                } else {
                    collectStandardTestCases(baseRequest, url, contentType, bodyStr, baseLength, queue);
                }
            }

            int total = queue.size();
            if (total == 0) {
                updateStatus("Status: Completed (0 test cases generated)");
                return;
            }

            AtomicInteger completed = new AtomicInteger(0);
            for (TestCase tc : queue) {
                if (unloaded.get() || Thread.currentThread().isInterrupted()) {
                    return;
                }
                int current = completed.incrementAndGet();
                updateStatus("Status: Running test " + current + " / " + total + "...");
                sendAndEvaluate(tc);
                if (Thread.currentThread().isInterrupted()) {
                    return;
                }
            }

            updateStatus("Status: Completed (" + total + " / " + total + " tests)");
        } catch (Exception e) {
            api.logging().logToError("[Price Manipulation Hunter] Error during analysis: " + e.getMessage(), e);
            updateStatus("Status: Error occurred (check Extensions > Errors tab)");
        }
    }

    private void collectStandardTestCases(HttpRequest baseRequest, String url, String contentType, String bodyStr, int baseLength, List<TestCase> queue) {
        boolean foundPriceParam = false;

        for (ParsedHttpParameter param : baseRequest.parameters()) {
            if (param.type() == HttpParameterType.COOKIE) continue;
            String pname = param.name().toLowerCase();

            if (containsAny(pname, PRICE_KEYWORDS)) {
                if (!pname.contains("discount")) {
                    foundPriceParam = true;
                }
                for (Object payload : PRICE_PAYLOADS) {
                    HttpParameter updated = HttpParameter.parameter(param.name(), String.valueOf(payload), param.type());
                    HttpRequest tampered = baseRequest.withUpdatedParameters(updated);
                    queue.add(new TestCase(tampered, url, "Mutation", "Form/URL", param.name(), String.valueOf(payload), baseLength));
                }
            } else if (containsAny(pname, QTY_KEYWORDS)) {
                for (Object payload : QTY_PAYLOADS) {
                    HttpParameter updated = HttpParameter.parameter(param.name(), String.valueOf(payload), param.type());
                    HttpRequest tampered = baseRequest.withUpdatedParameters(updated);
                    queue.add(new TestCase(tampered, url, "Mutation", "Form/URL", param.name(), String.valueOf(payload), baseLength));
                }
            }
        }

        if (!foundPriceParam) {
            if (contentType != null && contentType.toLowerCase().contains("multipart/form-data") && contentType.toLowerCase().contains("boundary=")) {
                String boundary = contentType.substring(contentType.toLowerCase().indexOf("boundary=") + 9).trim();
                int semiIdx = boundary.indexOf(';');
                if (semiIdx != -1) {
                    boundary = boundary.substring(0, semiIdx).trim();
                }
                String endMarker = "--" + boundary + "--";
                if (bodyStr.contains(endMarker)) {
                    for (String injName : INJECTION_PARAMS) {
                        String part = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + injName + "\"\r\n\r\n1\r\n" + endMarker;
                        String newBody = bodyStr.replace(endMarker, part);
                        HttpRequest tampered = baseRequest.withBody(newBody);
                        queue.add(new TestCase(tampered, url, "Injection", "Multipart", injName, "1", baseLength));
                    }
                }
            } else {
                HttpParameterType type = "POST".equalsIgnoreCase(baseRequest.method()) ? HttpParameterType.BODY : HttpParameterType.URL;
                for (String injName : INJECTION_PARAMS) {
                    HttpParameter injected = HttpParameter.parameter(injName, "1", type);
                    HttpRequest tampered = baseRequest.withAddedParameters(injected);
                    queue.add(new TestCase(tampered, url, "Injection", "Form/URL", injName, "1", baseLength));
                }
            }
        }
    }

    private void collectJsonTestCases(HttpRequest baseRequest, String url, String bodyStr, int baseLength, List<TestCase> queue) {
        JsonElement root;
        try {
            root = JsonParser.parseString(bodyStr);
        } catch (Exception e) {
            api.logging().logToError("[Price Manipulation Hunter] Invalid JSON payload skipped: " + e.getMessage());
            return;
        }

        List<List<String>> foundPaths = new ArrayList<>();
        findJsonKeys(root, new ArrayList<>(), foundPaths);
        boolean foundPriceParam = false;

        for (List<String> path : foundPaths) {
            String keyDisplay = String.join(".", path);
            String lastKey = path.get(path.size() - 1).toLowerCase();
            boolean isQty = containsAny(lastKey, QTY_KEYWORDS);
            List<Object> payloads = isQty ? QTY_PAYLOADS : PRICE_PAYLOADS;

            if (!isQty && !lastKey.contains("discount")) {
                foundPriceParam = true;
            }

            for (Object payload : payloads) {
                JsonElement copy = root.deepCopy();
                setJsonValue(copy, path, payload);
                HttpRequest tampered = baseRequest.withBody(gson.toJson(copy));
                queue.add(new TestCase(tampered, url, "Mutation", "JSON", keyDisplay, String.valueOf(payload), baseLength));
            }
        }

        if (!foundPriceParam && root.isJsonObject()) {
            for (String injName : INJECTION_PARAMS) {
                JsonObject copy = root.getAsJsonObject().deepCopy();
                copy.addProperty(injName, 1);
                HttpRequest tampered = baseRequest.withBody(gson.toJson(copy));
                queue.add(new TestCase(tampered, url, "Injection", "JSON", injName, "1", baseLength));
            }
        }
    }

    private void findJsonKeys(JsonElement element, List<String> currentPath, List<List<String>> foundPaths) {
        if (element.isJsonObject()) {
            for (Map.Entry<String, JsonElement> entry : element.getAsJsonObject().entrySet()) {
                List<String> newPath = new ArrayList<>(currentPath);
                newPath.add(entry.getKey());
                String keyLower = entry.getKey().toLowerCase();
                if ((containsAny(keyLower, PRICE_KEYWORDS) || containsAny(keyLower, QTY_KEYWORDS)) && entry.getValue().isJsonPrimitive()) {
                    foundPaths.add(newPath);
                }
                findJsonKeys(entry.getValue(), newPath, foundPaths);
            }
        } else if (element.isJsonArray()) {
            JsonArray arr = element.getAsJsonArray();
            for (int i = 0; i < arr.size(); i++) {
                List<String> newPath = new ArrayList<>(currentPath);
                newPath.add(String.valueOf(i));
                findJsonKeys(arr.get(i), newPath, foundPaths);
            }
        }
    }

    private void setJsonValue(JsonElement current, List<String> path, Object value) {
        for (int i = 0; i < path.size() - 1; i++) {
            String segment = path.get(i);
            if (current.isJsonObject()) {
                current = current.getAsJsonObject().get(segment);
            } else if (current.isJsonArray()) {
                current = current.getAsJsonArray().get(Integer.parseInt(segment));
            }
        }
        String lastKey = path.get(path.size() - 1);
        if (current != null && current.isJsonObject()) {
            JsonObject obj = current.getAsJsonObject();
            if (value instanceof Number) {
                obj.addProperty(lastKey, (Number) value);
            } else {
                obj.addProperty(lastKey, String.valueOf(value));
            }
        }
    }

    private void sendAndEvaluate(TestCase tc) {
        if (unloaded.get() || Thread.currentThread().isInterrupted()) {
            return;
        }

        int delayMs = getConfiguredDelayMs();
        if (delayMs > 0) {
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }

        if (unloaded.get() || Thread.currentThread().isInterrupted()) {
            return;
        }

        RedirectResult result = sendWithRedirect(tc.tampered, 3);
        if (result == null || result.finalResponse == null || unloaded.get()) return;

        HttpResponse finalResp = result.finalResponse;
        int status = finalResp.statusCode();
        int respLen = finalResp.toByteArray().length();
        String lenDisplay = respLen + " (" + tc.baseLength + ")";
        String verdict = "Rejected / Ignored";

        if (status == 429) {
            verdict = "[!] Rate Limited (429)";
        } else if (status == 200) {
            if ("Mutation".equals(tc.mode)) {
                verdict = "[!] VULNERABLE (Accepted)";
            } else if ("Injection".equals(tc.mode) && Math.abs(respLen - tc.baseLength) > 15) {
                verdict = "[?] SUSPICIOUS (Body Changed)";
            }
        }

        final String finalVerdict = verdict;
        LogEntry entry = new LogEntry(tc.tampered, finalResp);
        SwingUtilities.invokeLater(() -> {
            if (!unloaded.get()) {
                logEntries.add(entry);
                tableModel.addRow(new Object[]{tc.url, tc.mode, tc.fmt, tc.paramName, tc.payload, result.statusChain, lenDisplay, finalVerdict});
            }
        });
    }

    private RedirectResult sendWithRedirect(HttpRequest initialRequest, int maxRedirects) {
        if (unloaded.get() || Thread.currentThread().isInterrupted()) {
            return null;
        }

        HttpRequestResponse reqResp = api.http().sendRequest(initialRequest);
        HttpResponse response = reqResp.response();
        if (response == null) return null;

        int status = response.statusCode();
        StringBuilder chain = new StringBuilder(String.valueOf(status));

        Map<String, String> cookies = new LinkedHashMap<>();
        String initialCookieHeader = initialRequest.headerValue("Cookie");
        if (initialCookieHeader != null) {
            for (String part : initialCookieHeader.split(";")) {
                String[] kv = part.trim().split("=", 2);
                if (kv.length == 2) cookies.put(kv[0], kv[1]);
            }
        }

        URI originalUri = URI.create(initialRequest.url());
        String originalHost = originalUri.getHost();
        URI currentUri = originalUri;
        int hops = 0;

        while ((status == 301 || status == 302 || status == 303 || status == 307 || status == 308) && hops < maxRedirects) {
            if (unloaded.get() || Thread.currentThread().isInterrupted()) {
                return null;
            }

            hops++;
            String location = null;
            for (HttpHeader h : response.headers()) {
                if ("location".equalsIgnoreCase(h.name())) {
                    location = h.value().trim();
                } else if ("set-cookie".equalsIgnoreCase(h.name())) {
                    String pair = h.value().split(";")[0].trim();
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) cookies.put(kv[0], kv[1]);
                }
            }

            if (location == null || location.isEmpty()) break;

            try {
                URI nextUri = currentUri.resolve(location);
                String nextHost = nextUri.getHost();
                String nextScheme = nextUri.getScheme();

                if (nextHost == null || originalHost == null || !nextHost.equalsIgnoreCase(originalHost)) {
                    chain.append(" -> [Blocked Cross-Host Redirect]");
                    break;
                }
                if (nextScheme == null || (!"http".equalsIgnoreCase(nextScheme) && !"https".equalsIgnoreCase(nextScheme))) {
                    chain.append(" -> [Blocked Non-HTTP Redirect]");
                    break;
                }

                currentUri = nextUri;
                int port = nextUri.getPort() != -1 ? nextUri.getPort() : ("https".equalsIgnoreCase(nextScheme) ? 443 : 80);
                boolean secure = "https".equalsIgnoreCase(nextScheme);

                HttpService nextService = HttpService.httpService(nextHost, port, secure);
                String pathAndQuery = nextUri.getRawPath() + (nextUri.getRawQuery() != null ? "?" + nextUri.getRawQuery() : "");
                if (pathAndQuery.isEmpty()) pathAndQuery = "/";

                HttpRequest followReq = HttpRequest.httpRequest(nextService,
                        "GET " + pathAndQuery + " HTTP/1.1\r\n" +
                        "Host: " + nextHost + "\r\n" +
                        "User-Agent: Mozilla/5.0\r\n" +
                        "Accept: */*\r\n" +
                        "Connection: close\r\n\r\n");

                if (!cookies.isEmpty()) {
                    List<String> cookiePairs = new ArrayList<>();
                    for (Map.Entry<String, String> c : cookies.entrySet()) {
                        cookiePairs.add(c.getKey() + "=" + c.getValue());
                    }
                    followReq = followReq.withAddedHeader("Cookie", String.join("; ", cookiePairs));
                }

                reqResp = api.http().sendRequest(followReq);
                response = reqResp.response();
                if (response == null) break;

                status = response.statusCode();
                chain.append(" -> ").append(status);
            } catch (Exception e) {
                api.logging().logToError("Redirect follow error: " + e.getMessage());
                break;
            }
        }

        return new RedirectResult(response, chain.toString());
    }

    private boolean containsAny(String target, List<String> keywords) {
        for (String kw : keywords) {
            if (target.contains(kw)) return true;
        }
        return false;
    }
}
