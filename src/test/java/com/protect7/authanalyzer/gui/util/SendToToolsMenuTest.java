package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;

import org.junit.Before;
import org.junit.Test;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

import com.protect7.authanalyzer.gui.util.SendToToolsMenu.MessageKind;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;

public class SendToToolsMenuTest extends AbstractTest {

	private StubMontoyaApi stub;
	private HttpService service;

	@Before
	public void setUp() {
		stub = new StubMontoyaApi();
		service = HttpService.httpService("example.com", 443, true);
	}

	private static ByteArray requestBytes(String body) {
		return ByteArray.byteArray(("GET /edited HTTP/1.1\r\nHost: example.com\r\n\r\n" + body).getBytes());
	}

	private static ByteArray responseBytes() {
		return ByteArray.byteArray("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello".getBytes());
	}

	private static HttpRequest request(HttpService service) {
		return HttpRequest.httpRequest(service,
				ByteArray.byteArray("GET /original HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes()));
	}

	private static List<String> labels(JPopupMenu menu) {
		List<String> labels = new ArrayList<>();
		for (int i = 0; i < menu.getComponentCount(); i++) {
			if (menu.getComponent(i) instanceof JMenuItem item) {
				labels.add(item.getText());
			}
		}
		return labels;
	}

	private static void click(JPopupMenu menu, String text) {
		for (int i = 0; i < menu.getComponentCount(); i++) {
			if (menu.getComponent(i) instanceof JMenuItem item && text.equals(item.getText())) {
				assertTrue("item should be enabled: " + text, item.isEnabled());
				item.doClick();
				return;
			}
		}
		throw new AssertionError("no menu item: " + text);
	}

	@Test
	public void requestMenuListsRequestDestinationsInOrder() {
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.REQUEST, requestBytes("x"), service, null);
		assertNotNull(menu);
		assertEquals(List.of("Send to Intruder", "Send to Repeater", "Send to Comparer (request)", "Send to Decoder",
				"Send to Organizer"), labels(menu));
	}

	@Test
	public void responseMenuListsOnlyResponseDestinations() {
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.RESPONSE, responseBytes(), service,
				request(service));
		assertNotNull(menu);
		assertEquals(List.of("Send to Comparer (response)", "Send to Decoder", "Send to Organizer"), labels(menu));
	}

	@Test
	public void requestItemsDispatchEditedBytesToEachTool() {
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.REQUEST, requestBytes("edited-body"), service,
				null);
		click(menu, "Send to Intruder");
		click(menu, "Send to Repeater");
		click(menu, "Send to Comparer (request)");
		click(menu, "Send to Decoder");
		click(menu, "Send to Organizer");

		assertEquals(1, stub.recordingIntruder.requests.size());
		assertEquals("/edited", stub.recordingIntruder.requests.get(0).path());
		assertEquals("edited-body", stub.recordingIntruder.requests.get(0).bodyToString());
		assertEquals(1, stub.recordingRepeater.requests.size());
		assertEquals("/edited", stub.recordingRepeater.requests.get(0).path());
		assertEquals(1, stub.recordingComparer.data.size());
		assertTrue(new String(stub.recordingComparer.data.get(0).getBytes()).contains("edited-body"));
		assertEquals(1, stub.recordingDecoder.data.size());
		assertTrue(new String(stub.recordingDecoder.data.get(0).getBytes()).contains("edited-body"));
		assertEquals(1, stub.recordingOrganizer.requests.size());
		assertEquals("/edited", stub.recordingOrganizer.requests.get(0).path());
		assertTrue(stub.recordingOrganizer.requestResponses.isEmpty());
	}

	@Test
	public void responseItemsDispatchEditedResponseAndOrganizerPair() {
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.RESPONSE, responseBytes(), service,
				request(service));
		click(menu, "Send to Comparer (response)");
		click(menu, "Send to Decoder");
		click(menu, "Send to Organizer");

		assertTrue(stub.recordingIntruder.requests.isEmpty());
		assertTrue(stub.recordingRepeater.requests.isEmpty());
		assertEquals(1, stub.recordingComparer.data.size());
		assertTrue(new String(stub.recordingComparer.data.get(0).getBytes()).contains("hello"));
		assertEquals(1, stub.recordingDecoder.data.size());
		assertEquals(1, stub.recordingOrganizer.requestResponses.size());
		assertEquals("/original", stub.recordingOrganizer.requestResponses.get(0).request().path());
		assertEquals(200, stub.recordingOrganizer.requestResponses.get(0).response().statusCode());
		assertTrue(stub.recordingOrganizer.requests.isEmpty());
	}

	@Test
	public void responseOrganizerDisabledWithoutSiblingRequest() {
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.RESPONSE, responseBytes(), service, null);
		for (int i = 0; i < menu.getComponentCount(); i++) {
			if (menu.getComponent(i) instanceof JMenuItem item && "Send to Organizer".equals(item.getText())) {
				assertFalse(item.isEnabled());
			}
		}
	}

	@Test
	public void nullAndEmptyContentsProduceNoMenu() {
		SendToToolsMenu helper = new SendToToolsMenu(stub);
		assertNull(helper.buildMenu(MessageKind.REQUEST, null, service, null));
		assertNull(helper.buildMenu(MessageKind.REQUEST, ByteArray.byteArray(new byte[0]), service, null));
		assertNull(helper.buildMenu(null, requestBytes("x"), service, null));
	}

	@Test
	public void nullApiProducesDisabledMenu() {
		JPopupMenu menu = new SendToToolsMenu(null).buildMenu(MessageKind.REQUEST, requestBytes("x"), service, null);
		assertNotNull(menu);
		for (int i = 0; i < menu.getComponentCount(); i++) {
			if (menu.getComponent(i) instanceof JMenuItem item) {
				assertFalse(item.isEnabled());
			}
		}
	}

	@Test
	public void dispatchFailureIsLoggedAndSwallowed() {
		stub.recordingIntruder.failure = new RuntimeException("intruder boom");
		JPopupMenu menu = new SendToToolsMenu(stub).buildMenu(MessageKind.REQUEST, requestBytes("x"), service, null);
		click(menu, "Send to Intruder");
		assertTrue(stub.recordingIntruder.requests.isEmpty());
		assertFalse(stub.logError.isEmpty());
		assertTrue(stub.logError.get(0).contains("Send to Intruder"));
	}

	@Test
	public void attachAddsOnlyOneListener() {
		JLabel label = new JLabel("x");
		SendToToolsMenu.attach(label, () -> null);
		SendToToolsMenu.attach(label, () -> null);
		assertEquals(1, label.getMouseListeners().length);
		SendToToolsMenu.attach(null, () -> null);
		SendToToolsMenu.attach(label, null);
	}
}
