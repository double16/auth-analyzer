package com.protect7.authanalyzer.gui.main;

import java.awt.Component;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;

import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.auth.SessionRegistry;
import com.protect7.authanalyzer.gui.util.SendToToolsMenu;
import com.protect7.authanalyzer.util.CurrentConfig;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.RawEditor;

public class RequestResponsePanel extends JTabbedPane {

	private static final long serialVersionUID = 5940984512441844430L;
	public final String TITLE_ORIGINAL = "Original";
	private final HashMap<String, SessionTabbedPane> sessionTabbedPaneMap = new HashMap<>();
	private final List<String> sessionOrder = new ArrayList<>();
	private final CenterPanel centerPanel;
	private final int paneId;
	private int selectedIndex = 0;

	public RequestResponsePanel(int paneId, CenterPanel centerPanel) {
		this.paneId = paneId;
		this.centerPanel = centerPanel;
		init();
		addChangeListener(e -> {
			SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
			if (sessionTabbedPane != null && sessionTabbedPane.getTabCount() == 2) {
				if (sessionTabbedPane.getSelectedIndex() != selectedIndex) {
					sessionTabbedPane.setSelectedIndex(selectedIndex);
				} else {
					centerPanel.updateDiffPane();
				}
			}
		});
	}

	public void init() {
		removeAll();
		sessionOrder.clear();
		sessionTabbedPaneMap.clear();
		SessionTabbedPane originalSessionTabbedPane = new SessionTabbedPane(TITLE_ORIGINAL);
		add(TITLE_ORIGINAL, originalSessionTabbedPane);
		sessionTabbedPaneMap.put(TITLE_ORIGINAL, originalSessionTabbedPane);
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			SessionTabbedPane sessionTabbedPane = new SessionTabbedPane(session.getName());
			add(session.getName(), sessionTabbedPane);
			sessionTabbedPaneMap.put(session.getName(), sessionTabbedPane);
			sessionOrder.add(session.getName());
		}
		if (paneId == 1 && getTabCount() > 1) {
			setSelectedIndex(1);
		}
		applyBaselineVisibility();
	}

	/**
	 * Reconciles this pane with {@link CurrentConfig}: creates a pane for each
	 * configured session that has none yet and drops panes for sessions that are no
	 * longer configured. Existing panes are reused so rendered request/response
	 * content is preserved. Visibility (baseline hiding) is left to
	 * {@link #applyBaselineVisibility()}.
	 */
	public void syncSessions() {
		Set<String> desired = new LinkedHashSet<>();
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			if (session != null && session.getName() != null && !TITLE_ORIGINAL.equals(session.getName())) {
				desired.add(session.getName());
			}
		}
		for (String name : desired) {
			if (!sessionTabbedPaneMap.containsKey(name)) {
				sessionTabbedPaneMap.put(name, new SessionTabbedPane(name));
			}
		}
		Iterator<String> iterator = sessionTabbedPaneMap.keySet().iterator();
		while (iterator.hasNext()) {
			String name = iterator.next();
			if (!TITLE_ORIGINAL.equals(name) && !desired.contains(name)) {
				int index = indexOfTab(name);
				if (index >= 0) {
					removeTabAt(index);
				}
				iterator.remove();
			}
		}
		sessionOrder.clear();
		sessionOrder.addAll(desired);
	}

	public Set<String> getSessionPaneNames() {
		Set<String> names = new LinkedHashSet<>();
		for (String name : sessionOrder) {
			if (sessionTabbedPaneMap.containsKey(name)) {
				names.add(name);
			}
		}
		return Set.copyOf(names);
	}

	private SessionTabbedPane ensureSessionPane(String sessionName) {
		if (sessionName == null) {
			return null;
		}
		SessionTabbedPane existing = sessionTabbedPaneMap.get(sessionName);
		if (existing != null) {
			return existing;
		}
		if (CurrentConfig.getCurrentConfig().getSessionByName(sessionName) == null) {
			return null;
		}
		SessionTabbedPane created = new SessionTabbedPane(sessionName);
		sessionTabbedPaneMap.put(sessionName, created);
		sessionOrder.add(sessionName);
		applyBaselineVisibility();
		return created;
	}

	/**
	 * Hides the visible tab for the current baseline session (keeping the
	 * {@code Original} tab), and re-shows a session's tab when it stops being the
	 * baseline. The underlying {@link SessionTabbedPane} is retained in
	 * {@link #sessionTabbedPaneMap} so message rendering is unaffected.
	 */
	public void applyBaselineVisibility() {
		String selectedTitle = null;
		if (getTabCount() > 0 && getSelectedIndex() >= 0) {
			selectedTitle = getTitleAt(getSelectedIndex());
		}
		for (int i = getTabCount() - 1; i >= 0; i--) {
			String title = getTitleAt(i);
			if (!TITLE_ORIGINAL.equals(title) && SessionRegistry.getInstance().isBaseline(title)) {
				removeTabAt(i);
			}
		}
		int insertIndex = sessionTabbedPaneMap.containsKey(TITLE_ORIGINAL) ? 1 : 0;
		for (String name : sessionOrder) {
			if (!sessionTabbedPaneMap.containsKey(name) || SessionRegistry.getInstance().isBaseline(name)) {
				continue;
			}
			if (indexOfTab(name) == -1) {
				insertTab(name, null, sessionTabbedPaneMap.get(name), null, insertIndex);
			}
			insertIndex++;
		}
		if (selectedTitle != null) {
			int selectedIndexToRestore = indexOfTab(selectedTitle);
			if (selectedIndexToRestore >= 0) {
				setSelectedIndex(selectedIndexToRestore);
				return;
			}
		}
		int originalIndex = indexOfTab(TITLE_ORIGINAL);
		if (originalIndex >= 0) {
			setSelectedIndex(originalIndex);
		} else if (getTabCount() > 0) {
			setSelectedIndex(0);
		}
	}

	public void setRequestMessage(String sessionName, Component component, RawEditor messageEditor) {
		setRequestMessage(sessionName, component, messageEditor, null);
	}

	public void setRequestMessage(String sessionName, Component component, RawEditor messageEditor,
			HttpRequestResponse requestResponse) {
		SessionTabbedPane sessionTabbedPane = ensureSessionPane(sessionName);
		if (sessionTabbedPane != null) {
			sessionTabbedPane.setRequestMessage(component, messageEditor, requestResponse);
		}
	}

	public void setResponseMessage(String sessionName, Component component, RawEditor messageEditor) {
		setResponseMessage(sessionName, component, messageEditor, null);
	}

	public void setResponseMessage(String sessionName, Component component, RawEditor messageEditor,
			HttpRequestResponse requestResponse) {
		SessionTabbedPane sessionTabbedPane = ensureSessionPane(sessionName);
		if (sessionTabbedPane != null) {
			sessionTabbedPane.setResponseMessage(component, messageEditor, requestResponse);
		}
	}

	public String getSelectedSession() {
		return getTitleAt(getSelectedIndex());
	}

	public String getSelectedMessage() {
		SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
		if (sessionTabbedPane != null) {
			return sessionTabbedPane.getTitleAt(sessionTabbedPane.getSelectedIndex());
		}
		return null;
	}

	public SessionTabbedPane getSelectedSessionTabbedPane() {
		return (SessionTabbedPane) getSelectedComponent();
	}

	public String getCurrentMessageString() {
		SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
		if (sessionTabbedPane != null) {
			return sessionTabbedPane.getCurrentMessageString();
		}
		return null;
	}

	public boolean setTabbedPaneIndex(int index) {
		SessionTabbedPane sessionTabbedPane = getSelectedSessionTabbedPane();
		if (sessionTabbedPane != null) {
			if (sessionTabbedPane.getSelectedIndex() != index) {
				if (sessionTabbedPane.getTabCount() > index) {
					sessionTabbedPane.setSelectedIndex(index);
					return true;
				}
			}
		}
		return false;
	}

	private class SessionTabbedPane extends JTabbedPane {

		private static final long serialVersionUID = -4100725845615986632L;
		private final String TITLE_REQUEST = "Request";
		private final String TITLE_RESPONSE = "Response";
		private RawEditor requestMessageEditor = null;
		private RawEditor responseMessageEditor = null;
		private HttpService service = null;

		public SessionTabbedPane(String name) {
			add(TITLE_REQUEST, new JPanel());
			add(TITLE_RESPONSE, new JPanel());
			addChangeListener(e -> {
				selectedIndex = getSelectedIndex();
				centerPanel.updateOtherTabbedPane(paneId, getSelectedIndex());
			});
		}

		public void setRequestMessage(Component component, RawEditor messageEditor) {
			setRequestMessage(component, messageEditor, null);
		}

		public void setRequestMessage(Component component, RawEditor messageEditor,
				HttpRequestResponse requestResponse) {
			requestMessageEditor = messageEditor;
			rememberService(requestResponse);
			setComponentAt(0, component);
			if (messageEditor != null) {
				SendToToolsMenu.attach(component,
						() -> requestMessageEditor == null
								? null
								: new SendToToolsMenu(AuthAnalyzerExtension.api).buildMenu(
										SendToToolsMenu.MessageKind.REQUEST, requestMessageEditor.getContents(),
										service, null));
			}
		}

		public void setResponseMessage(Component component, RawEditor messageEditor) {
			setResponseMessage(component, messageEditor, null);
		}

		public void setResponseMessage(Component component, RawEditor messageEditor,
				HttpRequestResponse requestResponse) {
			responseMessageEditor = messageEditor;
			rememberService(requestResponse);
			setComponentAt(1, component);
			if (messageEditor != null) {
				SendToToolsMenu.attach(component,
						() -> responseMessageEditor == null
								? null
								: new SendToToolsMenu(AuthAnalyzerExtension.api).buildMenu(
										SendToToolsMenu.MessageKind.RESPONSE, responseMessageEditor.getContents(),
										service, currentRequest()));
			}
		}

		private void rememberService(HttpRequestResponse requestResponse) {
			if (requestResponse != null && requestResponse.request() != null) {
				service = requestResponse.request().httpService();
			}
		}

		private HttpRequest currentRequest() {
			if (requestMessageEditor == null) {
				return null;
			}
			try {
				return service != null
						? HttpRequest.httpRequest(service, requestMessageEditor.getContents())
						: HttpRequest.httpRequest(requestMessageEditor.getContents());
			} catch (RuntimeException e) {
				return null;
			}
		}

		public String getCurrentMessageString() {
			if (getSelectedIndex() == 0) {
				if (requestMessageEditor != null) {
					return new String(requestMessageEditor.getContents().getBytes());
				}
			}
			if (getSelectedIndex() == 1) {
				if (responseMessageEditor != null) {
					return new String(responseMessageEditor.getContents().getBytes());
				}
			}
			return null;
		}
	}
}
