package com.protect7.authanalyzer.support;

import java.io.PrintStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.http.Http;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * In-memory stub of the Burp MontoyaApi used by unit tests. Only the interfaces
 * actually exercised by the tested code are implemented; everything else throws
 * UnsupportedOperationException.
 */
public class StubMontoyaApi implements MontoyaApi {

	public final Map<String, String> preferencesMap = new HashMap<>();
	public final Map<String, String> extensionDataMap = new HashMap<>();
	public boolean extensionDataUnavailable;
	public final List<String> logOutput = new ArrayList<>();
	public final List<String> logError = new ArrayList<>();
	public final List<HttpRequestResponse> siteMapEntries = new ArrayList<>();
	public boolean[] scopeInScope = {true};
	public List<HttpRequestResponse> sendRequestResponses = new ArrayList<>();
	public burp.api.montoya.ui.editor.HttpRequestEditor lastHttpRequestEditor;
	public burp.api.montoya.ui.editor.HttpResponseEditor lastHttpResponseEditor;
	public final RecordingIntruder recordingIntruder = new RecordingIntruder();
	public final RecordingRepeater recordingRepeater = new RecordingRepeater();
	public final RecordingComparer recordingComparer = new RecordingComparer();
	public final RecordingDecoder recordingDecoder = new RecordingDecoder();
	public final RecordingOrganizer recordingOrganizer = new RecordingOrganizer();
	/** All registrations created by the stub, keyed by label. */
	public final Map<String, StubRegistration> registrations = new LinkedHashMap<>();
	/**
	 * Labels whose Registration.deregister() throws, to exercise unload error
	 * handling.
	 */
	public final Set<String> deregisterThrowingLabels = new HashSet<>();

	/** Registration whose deregistration state is observable from tests. */
	public static class StubRegistration implements Registration {
		private boolean registered = true;

		@Override
		public void deregister() {
			registered = false;
		}

		@Override
		public boolean isRegistered() {
			return registered;
		}
	}

	/** Records Intruder dispatches; throws {@code failure} when set. */
	public static class RecordingIntruder implements burp.api.montoya.intruder.Intruder {
		public final java.util.List<burp.api.montoya.http.message.requests.HttpRequest> requests = new ArrayList<>();
		public RuntimeException failure;

		@Override
		public burp.api.montoya.core.Registration registerPayloadProcessor(
				burp.api.montoya.intruder.PayloadProcessor payloadProcessor) {
			throw new UnsupportedOperationException();
		}

		@Override
		public burp.api.montoya.core.Registration registerPayloadGeneratorProvider(
				burp.api.montoya.intruder.PayloadGeneratorProvider payloadGeneratorProvider) {
			throw new UnsupportedOperationException();
		}

		@Override
		public void sendToIntruder(burp.api.montoya.http.HttpService service,
				burp.api.montoya.intruder.HttpRequestTemplate requestTemplate) {
			throw new UnsupportedOperationException();
		}

		@Override
		public void sendToIntruder(burp.api.montoya.http.HttpService service,
				burp.api.montoya.intruder.HttpRequestTemplate requestTemplate, String name) {
			throw new UnsupportedOperationException();
		}

		@Override
		public void sendToIntruder(burp.api.montoya.http.message.requests.HttpRequest request) {
			if (failure != null) {
				throw failure;
			}
			requests.add(request);
		}

		@Override
		public void sendToIntruder(burp.api.montoya.http.message.requests.HttpRequest request, String name) {
			sendToIntruder(request);
		}
	}

	/** Records Repeater dispatches; throws {@code failure} when set. */
	public static class RecordingRepeater implements burp.api.montoya.repeater.Repeater {
		public final java.util.List<burp.api.montoya.http.message.requests.HttpRequest> requests = new ArrayList<>();
		public RuntimeException failure;

		@Override
		public void sendToRepeater(burp.api.montoya.http.message.requests.HttpRequest request) {
			if (failure != null) {
				throw failure;
			}
			requests.add(request);
		}

		@Override
		public void sendToRepeater(burp.api.montoya.http.message.requests.HttpRequest request, String name) {
			sendToRepeater(request);
		}
	}

	/** Records Comparer dispatches; throws {@code failure} when set. */
	public static class RecordingComparer implements burp.api.montoya.comparer.Comparer {
		public final java.util.List<burp.api.montoya.core.ByteArray> data = new ArrayList<>();
		public RuntimeException failure;

		@Override
		public void sendToComparer(burp.api.montoya.core.ByteArray... data) {
			if (failure != null) {
				throw failure;
			}
			this.data.addAll(java.util.Arrays.asList(data));
		}
	}

	/** Records Decoder dispatches; throws {@code failure} when set. */
	public static class RecordingDecoder implements burp.api.montoya.decoder.Decoder {
		public final java.util.List<burp.api.montoya.core.ByteArray> data = new ArrayList<>();
		public RuntimeException failure;

		@Override
		public void sendToDecoder(burp.api.montoya.core.ByteArray data) {
			if (failure != null) {
				throw failure;
			}
			this.data.add(data);
		}
	}

	/** Records Organizer dispatches; throws {@code failure} when set. */
	public static class RecordingOrganizer implements burp.api.montoya.organizer.Organizer {
		public final java.util.List<burp.api.montoya.http.message.requests.HttpRequest> requests = new ArrayList<>();
		public final java.util.List<burp.api.montoya.http.message.HttpRequestResponse> requestResponses = new ArrayList<>();
		public RuntimeException failure;

		@Override
		public void sendToOrganizer(burp.api.montoya.http.message.requests.HttpRequest request) {
			if (failure != null) {
				throw failure;
			}
			requests.add(request);
		}

		@Override
		public void sendToOrganizer(burp.api.montoya.http.message.HttpRequestResponse requestResponse) {
			if (failure != null) {
				throw failure;
			}
			requestResponses.add(requestResponse);
		}

		@Override
		public java.util.List<burp.api.montoya.organizer.OrganizerItem> items() {
			return new ArrayList<>();
		}

		@Override
		public java.util.List<burp.api.montoya.organizer.OrganizerItem> items(
				burp.api.montoya.organizer.OrganizerItemFilter filter) {
			return new ArrayList<>();
		}
	}

	private StubRegistration register(String label) {
		StubRegistration registration = new StubRegistration() {
			@Override
			public void deregister() {
				if (deregisterThrowingLabels.contains(label)) {
					throw new RuntimeException("deregister boom for " + label);
				}
				super.deregister();
			}
		};
		registrations.put(label, registration);
		return registration;
	}

	@Override
	public Persistence persistence() {
		return new Persistence() {
			@Override
			public Preferences preferences() {
				return new Preferences() {
					@Override
					public String getString(String name) {
						return preferencesMap.get(name);
					}

					@Override
					public void setString(String name, String value) {
						preferencesMap.put(name, value);
					}

					@Override
					public void deleteString(String name) {
						preferencesMap.remove(name);
					}

					@Override
					public Set<String> stringKeys() {
						return preferencesMap.keySet();
					}

					@Override
					public Boolean getBoolean(String name) {
						return null;
					}

					@Override
					public void setBoolean(String name, boolean value) {
					}

					@Override
					public void deleteBoolean(String name) {
					}

					@Override
					public Set<String> booleanKeys() {
						return null;
					}

					@Override
					public Byte getByte(String name) {
						return null;
					}

					@Override
					public void setByte(String name, byte value) {
					}

					@Override
					public void deleteByte(String name) {
					}

					@Override
					public Set<String> byteKeys() {
						return null;
					}

					@Override
					public Short getShort(String name) {
						return null;
					}

					@Override
					public void setShort(String name, short value) {
					}

					@Override
					public void deleteShort(String name) {
					}

					@Override
					public Set<String> shortKeys() {
						return null;
					}

					@Override
					public Integer getInteger(String name) {
						return null;
					}

					@Override
					public void setInteger(String name, int value) {
					}

					@Override
					public void deleteInteger(String name) {
					}

					@Override
					public Set<String> integerKeys() {
						return null;
					}

					@Override
					public Long getLong(String name) {
						return null;
					}

					@Override
					public void setLong(String name, long value) {
					}

					@Override
					public void deleteLong(String name) {
					}

					@Override
					public Set<String> longKeys() {
						return null;
					}
				};
			}

			@Override
			public burp.api.montoya.persistence.PersistedObject extensionData() {
				if (extensionDataUnavailable) {
					throw new UnsupportedOperationException("extensionData unavailable");
				}
				InvocationHandler handler = (proxy, method, args) -> {
					switch (method.getName()) {
						case "getString" :
							return extensionDataMap.get(args[0]);
						case "setString" :
							if (args[1] == null) {
								extensionDataMap.remove(args[0]);
							} else {
								extensionDataMap.put((String) args[0], (String) args[1]);
							}
							return null;
						case "deleteString" :
							extensionDataMap.remove(args[0]);
							return null;
						case "stringKeys" :
							return new HashSet<>(extensionDataMap.keySet());
						case "toString" :
							return "StubPersistedObject";
						case "hashCode" :
							return System.identityHashCode(proxy);
						case "equals" :
							return proxy == args[0];
						default :
							throw new UnsupportedOperationException(method.getName());
					}
				};
				return (PersistedObject) Proxy.newProxyInstance(PersistedObject.class.getClassLoader(),
						new Class<?>[]{PersistedObject.class}, handler);
			}
		};
	}

	@Override
	public Logging logging() {
		return new Logging() {
			@Override
			public PrintStream output() {
				return System.out;
			}

			@Override
			public PrintStream error() {
				return System.err;
			}

			@Override
			public void logToOutput(String message) {
				logOutput.add(message == null ? "<null>" : message);
			}

			@Override
			public void logToOutput(Object message) {
				logOutput.add(message == null ? "<null>" : String.valueOf(message));
			}

			@Override
			public void logToError(String message) {
				logError.add(message == null ? "<null>" : message);
			}

			@Override
			public void logToError(String message, Throwable throwable) {
				logError.add(message + ": " + throwable);
			}

			@Override
			public void logToError(Throwable throwable) {
				logError.add(String.valueOf(throwable));
			}

			@Override
			public void raiseDebugEvent(String message) {
			}

			@Override
			public void raiseInfoEvent(String message) {
			}

			@Override
			public void raiseErrorEvent(String message) {
			}

			@Override
			public void raiseCriticalEvent(String message) {
			}
		};
	}

	@Override
	public SiteMap siteMap() {
		return new SiteMap() {
			@Override
			public List<HttpRequestResponse> requestResponses(burp.api.montoya.sitemap.SiteMapFilter filter) {
				return new ArrayList<>(siteMapEntries);
			}

			@Override
			public List<HttpRequestResponse> requestResponses() {
				return new ArrayList<>(siteMapEntries);
			}

			@Override
			public List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues(
					burp.api.montoya.sitemap.SiteMapFilter filter) {
				return new ArrayList<>();
			}

			@Override
			public List<burp.api.montoya.scanner.audit.issues.AuditIssue> issues() {
				return new ArrayList<>();
			}

			@Override
			public void add(HttpRequestResponse httpRequestResponse) {
				String url = httpRequestResponse.request().url();
				siteMapEntries.removeIf(entry -> entry.request().url().equals(url));
				siteMapEntries.add(httpRequestResponse);
			}

			@Override
			public void add(burp.api.montoya.scanner.audit.issues.AuditIssue auditIssue) {
			}
		};
	}

	@Override
	public Scope scope() {
		return new Scope() {
			@Override
			public boolean isInScope(String url) {
				return scopeInScope[0];
			}

			@Override
			public void includeInScope(String url) {
			}

			@Override
			public void excludeFromScope(String url) {
			}

			@Override
			public Registration registerScopeChangeHandler(burp.api.montoya.scope.ScopeChangeHandler handler) {
				return register("scopeChangeHandler");
			}
		};
	}

	@Override
	public Http http() {
		return new Http() {
			@Override
			public Registration registerHttpHandler(burp.api.montoya.http.handler.HttpHandler handler) {
				return register("httpHandler");
			}

			@Override
			public Registration registerSessionHandlingAction(
					burp.api.montoya.http.sessions.SessionHandlingAction action) {
				return register("sessionHandlingAction");
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request) {
				if (sendRequestResponses.isEmpty()) {
					return HttpRequestResponse.httpRequestResponse(request, null);
				}
				HttpRequestResponse response = sendRequestResponses.removeFirst();
				return response;
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.HttpMode httpMode) {
				return sendRequest(request);
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.HttpMode httpMode,
					String sessionInfo) {
				return sendRequest(request);
			}

			@Override
			public HttpRequestResponse sendRequest(HttpRequest request, burp.api.montoya.http.RequestOptions options) {
				return sendRequest(request);
			}

			@Override
			public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests) {
				return new ArrayList<>();
			}

			@Override
			public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests,
					burp.api.montoya.http.HttpMode httpMode) {
				return new ArrayList<>();
			}

			@Override
			public burp.api.montoya.http.execution.RequestExecutionEngine createRequestEngine() {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.execution.RequestExecutionEngine createRequestEngine(
					burp.api.montoya.http.execution.RequestEngineOptions options) {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.message.responses.analysis.ResponseKeywordsAnalyzer createResponseKeywordsAnalyzer(
					List<String> keywords) {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.message.responses.analysis.ResponseVariationsAnalyzer createResponseVariationsAnalyzer() {
				throw new UnsupportedOperationException();
			}

			@Override
			public burp.api.montoya.http.sessions.CookieJar cookieJar() {
				throw new UnsupportedOperationException();
			}
		};
	}

	@Override
	public Extension extension() {
		return new Extension() {
			@Override
			public void setName(String name) {
			}

			@Override
			public String filename() {
				return "AuthAnalyzer-dev-jar-with-dependencies.jar";
			}

			@Override
			public boolean isBapp() {
				return false;
			}

			@Override
			public void unload() {
			}

			@Override
			public Registration registerUnloadingHandler(burp.api.montoya.extension.ExtensionUnloadingHandler handler) {
				return register("unloadingHandler");
			}
		};
	}

	// Remaining methods are not exercised by the tested code.

	@Override
	public burp.api.montoya.ai.Ai ai() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.bambda.Bambda bambda() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.burpsuite.BurpSuite burpSuite() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.collaborator.Collaborator collaborator() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.comparer.Comparer comparer() {
		return recordingComparer;
	}

	@Override
	public burp.api.montoya.decoder.Decoder decoder() {
		return recordingDecoder;
	}

	@Override
	public burp.api.montoya.intruder.Intruder intruder() {
		return recordingIntruder;
	}

	@Override
	public burp.api.montoya.organizer.Organizer organizer() {
		return recordingOrganizer;
	}

	@Override
	public burp.api.montoya.project.Project project() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.proxy.Proxy proxy() {
		return new burp.api.montoya.proxy.Proxy() {
			@Override
			public void enableIntercept() {
			}

			@Override
			public void disableIntercept() {
			}

			@Override
			public boolean isInterceptEnabled() {
				return false;
			}

			@Override
			public List<burp.api.montoya.proxy.ProxyHttpRequestResponse> history() {
				return new ArrayList<>();
			}

			@Override
			public List<burp.api.montoya.proxy.ProxyHttpRequestResponse> history(
					burp.api.montoya.proxy.ProxyHistoryFilter filter) {
				return new ArrayList<>();
			}

			@Override
			public List<burp.api.montoya.proxy.ProxyWebSocketMessage> webSocketHistory() {
				return new ArrayList<>();
			}

			@Override
			public List<burp.api.montoya.proxy.ProxyWebSocketMessage> webSocketHistory(
					burp.api.montoya.proxy.ProxyWebSocketHistoryFilter filter) {
				return new ArrayList<>();
			}

			@Override
			public Registration registerRequestHandler(burp.api.montoya.proxy.http.ProxyRequestHandler handler) {
				return register("proxyRequestHandler");
			}

			@Override
			public Registration registerResponseHandler(burp.api.montoya.proxy.http.ProxyResponseHandler handler) {
				return register("proxyResponseHandler");
			}

			@Override
			public Registration registerWebSocketCreationHandler(
					burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler handler) {
				return register("proxyWebSocketCreationHandler");
			}
		};
	}

	@Override
	public burp.api.montoya.repeater.Repeater repeater() {
		return recordingRepeater;
	}

	@Override
	public burp.api.montoya.scanner.Scanner scanner() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.ui.UserInterface userInterface() {
		return new burp.api.montoya.ui.UserInterface() {
			@Override
			public burp.api.montoya.ui.menu.MenuBar menuBar() {
				return new burp.api.montoya.ui.menu.MenuBar() {
					@Override
					public Registration registerMenu(javax.swing.JMenu menu) {
						return register("menu");
					}

					@Override
					public Registration registerMenu(burp.api.montoya.ui.menu.Menu menu) {
						return register("menu");
					}
				};
			}

			@Override
			public Registration registerSuiteTab(String name, java.awt.Component tab) {
				return register("suiteTab");
			}

			@Override
			public Registration registerContextMenuItemsProvider(
					burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider provider) {
				return register("contextMenuProvider");
			}

			@Override
			public Registration registerHttpRequestEditorProvider(
					burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHttpResponseEditorProvider(
					burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerWebSocketMessageEditorProvider(
					burp.api.montoya.ui.editor.extension.WebSocketMessageEditorProvider provider) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKeyContext context, String keyName,
					burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKey hotKey,
					burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKeyContext context,
					burp.api.montoya.ui.hotkey.HotKey hotKey, burp.api.montoya.ui.hotkey.HotKeyHandler handler) {
				throw new UnsupportedOperationException();
			}
			@Override
			public Registration registerSettingsPanel(burp.api.montoya.ui.settings.SettingsPanel settingsPanel) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.RawEditor createRawEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				return new burp.api.montoya.ui.editor.RawEditor() {
					private byte[] contents = new byte[0];

					@Override
					public void setEditable(boolean editable) {
					}

					@Override
					public burp.api.montoya.core.ByteArray getContents() {
						return burp.api.montoya.core.ByteArray.byteArray(contents);
					}

					@Override
					public void setContents(burp.api.montoya.core.ByteArray contents) {
						this.contents = contents == null ? new byte[0] : contents.getBytes();
					}

					@Override
					public void setSearchExpression(String expression) {
					}

					@Override
					public boolean isModified() {
						return false;
					}

					@Override
					public int caretPosition() {
						return 0;
					}

					@Override
					public void setCaretPosition(int position) {
					}

					@Override
					public java.util.Optional<burp.api.montoya.ui.Selection> selection() {
						return java.util.Optional.empty();
					}

					@Override
					public java.awt.Component uiComponent() {
						return new javax.swing.JLabel();
					}
				};
			}
			@Override
			public burp.api.montoya.ui.editor.WebSocketMessageEditor createWebSocketMessageEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.editor.HttpRequestEditor createHttpRequestEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				burp.api.montoya.ui.editor.HttpRequestEditor editor = new burp.api.montoya.ui.editor.HttpRequestEditor() {
					private HttpRequest request;

					@Override
					public HttpRequest getRequest() {
						return request;
					}

					@Override
					public void setRequest(HttpRequest request) {
						this.request = request;
					}

					@Override
					public void setSearchExpression(String expression) {
					}

					@Override
					public boolean isModified() {
						return false;
					}

					@Override
					public int caretPosition() {
						return 0;
					}

					@Override
					public void setCaretPosition(int position) {
					}

					@Override
					public java.util.Optional<burp.api.montoya.ui.Selection> selection() {
						return java.util.Optional.empty();
					}

					@Override
					public java.awt.Component uiComponent() {
						return new javax.swing.JLabel();
					}
				};
				lastHttpRequestEditor = editor;
				return editor;
			}
			@Override
			public burp.api.montoya.ui.editor.HttpResponseEditor createHttpResponseEditor(
					burp.api.montoya.ui.editor.EditorOptions... options) {
				burp.api.montoya.ui.editor.HttpResponseEditor editor = new burp.api.montoya.ui.editor.HttpResponseEditor() {
					private burp.api.montoya.http.message.responses.HttpResponse response;

					@Override
					public burp.api.montoya.http.message.responses.HttpResponse getResponse() {
						return response;
					}

					@Override
					public void setResponse(burp.api.montoya.http.message.responses.HttpResponse response) {
						this.response = response;
					}

					@Override
					public void setSearchExpression(String expression) {
					}

					@Override
					public boolean isModified() {
						return false;
					}

					@Override
					public int caretPosition() {
						return 0;
					}

					@Override
					public void setCaretPosition(int position) {
					}

					@Override
					public java.util.Optional<burp.api.montoya.ui.Selection> selection() {
						return java.util.Optional.empty();
					}

					@Override
					public java.awt.Component uiComponent() {
						return new javax.swing.JLabel();
					}
				};
				lastHttpResponseEditor = editor;
				return editor;
			}
			@Override
			public void openSettingsWindow() {
				throw new UnsupportedOperationException();
			}
			@Override
			public void applyThemeToComponent(java.awt.Component component) {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.Theme currentTheme() {
				throw new UnsupportedOperationException();
			}
			@Override
			public java.awt.Font currentEditorFont() {
				throw new UnsupportedOperationException();
			}
			@Override
			public java.awt.Font currentDisplayFont() {
				throw new UnsupportedOperationException();
			}
			@Override
			public burp.api.montoya.ui.swing.SwingUtils swingUtils() {
				throw new UnsupportedOperationException();
			}
		};
	}

	@Override
	public burp.api.montoya.utilities.Utilities utilities() {
		throw new UnsupportedOperationException();
	}

	@Override
	public burp.api.montoya.websocket.WebSockets websockets() {
		throw new UnsupportedOperationException();
	}
}
