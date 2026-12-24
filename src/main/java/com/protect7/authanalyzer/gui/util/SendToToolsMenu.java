package com.protect7.authanalyzer.gui.util;

import java.awt.Component;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.function.Supplier;
import javax.swing.JComponent;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class SendToToolsMenu {

	public enum MessageKind {
		REQUEST, RESPONSE
	}

	private static final String ATTACHED_KEY = "authAnalyzerSendToToolsAttached";

	private final MontoyaApi api;

	public SendToToolsMenu(MontoyaApi api) {
		this.api = api;
	}

	public static void attach(Component component, Supplier<JPopupMenu> menuSupplier) {
		if (component == null || menuSupplier == null) {
			return;
		}
		if (component instanceof JComponent jComponent
				&& Boolean.TRUE.equals(jComponent.getClientProperty(ATTACHED_KEY))) {
			return;
		}
		if (component instanceof JComponent jComponent) {
			jComponent.putClientProperty(ATTACHED_KEY, Boolean.TRUE);
		}
		component.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {
				if (e.isPopupTrigger()) {
					showMenu(component, menuSupplier, e.getX(), e.getY());
				}
			}

			@Override
			public void mousePressed(MouseEvent e) {
				if (e.isPopupTrigger()) {
					showMenu(component, menuSupplier, e.getX(), e.getY());
				}
			}

			@Override
			public void mouseReleased(MouseEvent e) {
				if (e.isPopupTrigger()) {
					showMenu(component, menuSupplier, e.getX(), e.getY());
				}
			}
		});
	}

	private static void showMenu(Component component, Supplier<JPopupMenu> menuSupplier, int x, int y) {
		JPopupMenu menu = menuSupplier.get();
		if (menu != null) {
			menu.show(component, x, y);
		}
	}

	public JPopupMenu buildMenu(MessageKind kind, ByteArray contents, HttpService service, HttpRequest siblingRequest) {
		if (kind == null || contents == null || contents.getBytes().length == 0) {
			return null;
		}
		JPopupMenu menu = new JPopupMenu();
		if (kind == MessageKind.REQUEST) {
			addItem(menu, "Send to Intruder", () -> api.intruder().sendToIntruder(rebuildRequest(contents, service)));
			addItem(menu, "Send to Repeater", () -> api.repeater().sendToRepeater(rebuildRequest(contents, service)));
			addItem(menu, "Send to Comparer (request)", () -> api.comparer().sendToComparer(contents));
			addItem(menu, "Send to Decoder", () -> api.decoder().sendToDecoder(contents));
			addItem(menu, "Send to Organizer",
					() -> api.organizer().sendToOrganizer(rebuildRequest(contents, service)));
		} else {
			addItem(menu, "Send to Comparer (response)", () -> api.comparer().sendToComparer(contents));
			addItem(menu, "Send to Decoder", () -> api.decoder().sendToDecoder(contents));
			JMenuItem organizerItem = new JMenuItem("Send to Organizer");
			organizerItem.setEnabled(siblingRequest != null);
			organizerItem.addActionListener(e -> dispatch("Send to Organizer", () -> {
				HttpResponse response = HttpResponse.httpResponse(contents);
				HttpRequest request = siblingRequest;
				HttpService requestService = service != null ? service : siblingRequest.httpService();
				if (requestService != null) {
					request = HttpRequest.httpRequest(requestService, siblingRequest.toByteArray());
				}
				api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(request, response));
			}));
			menu.add(organizerItem);
		}
		if (api == null) {
			for (int i = 0; i < menu.getComponentCount(); i++) {
				if (menu.getComponent(i) instanceof JMenuItem item) {
					item.setEnabled(false);
				}
			}
		}
		return menu;
	}

	private void addItem(JPopupMenu menu, String text, Runnable action) {
		JMenuItem item = new JMenuItem(text);
		item.addActionListener(e -> dispatch(text, action));
		menu.add(item);
	}

	private HttpRequest rebuildRequest(ByteArray contents, HttpService service) {
		return service != null ? HttpRequest.httpRequest(service, contents) : HttpRequest.httpRequest(contents);
	}

	private void dispatch(String label, Runnable action) {
		if (api == null) {
			return;
		}
		try {
			action.run();
		} catch (RuntimeException ex) {
			try {
				api.logging().logToError("Auth Analyzer: failed to send message " + label + ": " + ex.getMessage(), ex);
			} catch (RuntimeException ignored) {
				// Logging must never mask the original dispatch failure handling.
			}
		}
	}
}
