package com.protect7.authanalyzer.auth;

import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Jython engine via reflection only (no compile-time dependency). Requires a
 * Burp-provided {@code org.python.util.PythonInterpreter}; when absent the flow
 * falls back to the built-in JWT flow.
 */
public class ReflectedJythonEngine implements AuthScriptEngine {

	private Object interpreter;
	private Method execFileMethod;
	private Method evalMethod;
	private Method setMethod;
	private volatile String lastError;

	@Override
	public boolean isAvailable() {
		try {
			Class.forName("org.python.util.PythonInterpreter");
			Class.forName("org.python.core.Py");
			return true;
		} catch (ClassNotFoundException e) {
			return false;
		}
	}

	@Override
	public synchronized void load(Path file, HttpSender sender) {
		Objects.requireNonNull(file, "file");
		if (!isAvailable()) {
			throw new IllegalStateException("Jython runtime (org.python) is not available in this Burp install");
		}
		try {
			Class<?> interpClass = Class.forName("org.python.util.PythonInterpreter");
			Object interp = interpClass.getDeclaredConstructor().newInstance();
			this.execFileMethod = interpClass.getMethod("execfile", String.class);
			this.evalMethod = interpClass.getMethod("eval", String.class);
			this.setMethod = interpClass.getMethod("set", String.class, Object.class);
			if (sender != null) {
				Class<?> pyClass = Class.forName("org.python.core.Py");
				Method java2py = pyClass.getMethod("java2py", Object.class);
				setMethod.invoke(interp, "auth_send_request", java2py.invoke(null, sender));
			}
			execFileMethod.invoke(interp, file.toAbsolutePath().toString());
			this.interpreter = interp;
			this.lastError = null;
		} catch (Exception e) {
			this.lastError = describe(e);
			throw new IllegalStateException("Failed to load Jython file " + file + ": " + lastError, e);
		}
	}

	@Override
	public synchronized String callJson(String functionName, String... jsonArguments) {
		if (interpreter == null || functionName == null || functionName.isBlank()) {
			lastError = "Jython script is not loaded";
			return null;
		}
		try {
			StringBuilder call = new StringBuilder(functionName).append('(');
			for (int i = 0; i < jsonArguments.length; i++) {
				if (i > 0) {
					call.append(", ");
				}
				setMethod.invoke(interpreter, "arg" + i, jsonArguments[i]);
				call.append("arg").append(i);
			}
			call.append(')');
			Object result = evalMethod.invoke(interpreter, call.toString());
			if (result == null || "org.python.core.PyNone".equals(result.getClass().getName())) {
				return null;
			}
			Class<?> pyClass = Class.forName("org.python.core.Py");
			Object converted = pyClass.getMethod("tojava", Object.class, Class.class).invoke(null, result,
					String.class);
			return converted == null ? null : converted.toString();
		} catch (Exception e) {
			lastError = describe(e);
			return null;
		}
	}

	@Override
	public synchronized void close() {
		interpreter = null;
		execFileMethod = null;
		evalMethod = null;
		setMethod = null;
	}

	@Override
	public String lastError() {
		return lastError;
	}

	private static String describe(Exception e) {
		Throwable cause = e.getCause() != null ? e.getCause() : e;
		String message = cause.getMessage();
		return cause.getClass().getSimpleName() + (message == null || message.isBlank() ? "" : ": " + message);
	}
}
