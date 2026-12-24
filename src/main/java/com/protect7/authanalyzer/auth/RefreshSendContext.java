package com.protect7.authanalyzer.auth;

import java.util.Optional;

/**
 * Thread-local label for the refresh operation currently in progress on this
 * thread. {@link JythonAuthFlowProvider} sets it around the script call that
 * may issue HTTP requests via the {@code auth_send_request} sender, so
 * {@link MontoyaHttpSender} can attribute those sends to an auth or CSRF
 * refresh for a specific user. Sends made without a context (e.g. while
 * resolving login credentials) are not refresh sends and carry no label.
 */
public final class RefreshSendContext {

	public record Context(String username, ExchangeRecord.Kind kind) {
		public Context {
			if (username == null || username.isBlank()) {
				throw new IllegalArgumentException("Username must not be blank");
			}
			if (kind != ExchangeRecord.Kind.AUTH_REFRESH && kind != ExchangeRecord.Kind.CSRF_REFRESH) {
				throw new IllegalArgumentException("Refresh context kind must be AUTH_REFRESH or CSRF_REFRESH");
			}
		}
	}

	private static final ThreadLocal<Context> CURRENT = new ThreadLocal<>();

	private RefreshSendContext() {
	}

	public static void set(String username, ExchangeRecord.Kind kind) {
		CURRENT.set(new Context(username, kind));
	}

	public static Optional<Context> current() {
		return Optional.ofNullable(CURRENT.get());
	}

	public static void clear() {
		CURRENT.remove();
	}
}
