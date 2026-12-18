package com.protect7.authanalyzer;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.protect7.authanalyzer.auth.JwtAuthFlowProvider;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.controller.HttpListener;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import org.junit.Before;
import org.junit.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;

public class ReproTest extends AbstractTest {

	private static String b64url(String input) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
	}

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	private static HttpResponseReceived proxyResponse(HttpRequest request, String rawResponse, ToolType toolType) {
		HttpResponse realResponse = HttpResponse.httpResponse(rawResponse);
		ToolSource toolSource = (ToolSource) Proxy.newProxyInstance(ReproTest.class.getClassLoader(),
				new Class<?>[]{ToolSource.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "toolType" :
							return toolType;
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				});
		return (HttpResponseReceived) Proxy.newProxyInstance(ReproTest.class.getClassLoader(),
				new Class<?>[]{HttpResponseReceived.class}, (proxy, method, args) -> {
					switch (method.getName()) {
						case "initiatingRequest" :
							return request;
						case "toolSource" :
							return toolSource;
						default :
							try {
								return realResponse.getClass().getMethod(method.getName(), method.getParameterTypes())
										.invoke(realResponse, args);
							} catch (java.lang.reflect.InvocationTargetException e) {
								throw e.getCause();
							}
					}
				});
	}

	@Test
	public void endToEndSessionFlow() throws Exception {
		AuthAnalyzerExtension.mainPanel = null;
		MainPanel mainPanel = new MainPanel();
		AuthAnalyzerExtension.mainPanel = mainPanel;

		SessionRegistry registry = SessionRegistry.getInstance();
		registry.clear();
		registry.setProvider(new JwtAuthFlowProvider("sub"));

		String payload = "{\"sub\":\"carlos-test\",\"aud\":\"https://example.com\"}";
		String token = b64url("{\"alg\":\"HS256\"}") + "." + b64url(payload) + "." + b64url("sig");

		HttpService service = HttpService.httpService("example.com", 443, true);
		HttpRequest request = HttpRequest.httpRequest(service,
				"POST /auth/session HTTP/2\r\nHost: example.com\r\n" + "Authorization: Bearer " + token + "\r\n"
						+ "Content-Length: 12\r\n"
						+ "Content-Type: application/x-www-form-urlencoded\r\n\r\ncsrf=abc123");
		HttpResponseReceived response = proxyResponse(request,
				"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}", ToolType.PROXY);

		new HttpListener().handleHttpResponseReceived(response);
		SwingUtilities.invokeAndWait(() -> {
		});

		JTable table = findTable(mainPanel);
		System.out.println("table rows: " + ((DefaultTableModel) table.getModel()).getRowCount());
		if (((DefaultTableModel) table.getModel()).getRowCount() > 0) {
			System.out.println("table row0 col0: " + ((DefaultTableModel) table.getModel()).getValueAt(0, 0));
		}
		System.out.println("registry: " + registry.getSessions());

		mainPanel.dispose();
		AuthAnalyzerExtension.mainPanel = null;
	}

	private JTable findTable(java.awt.Component component) {
		if (component instanceof JTable) {
			return (JTable) component;
		}
		if (component instanceof java.awt.Container) {
			for (java.awt.Component child : ((java.awt.Container) component).getComponents()) {
				JTable found = findTable(child);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}
}
