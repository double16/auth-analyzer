package com.protect7.authanalyzer.auth;

import java.nio.file.Path;

/**
 * Executes a Jython flow file. All script functions take JSON strings and
 * return a JSON string (or null for no result). The real implementation
 * ({@link ReflectedJythonEngine}) loads Jython reflectively, so the extension
 * keeps no compile-time Jython dependency.
 */
public interface AuthScriptEngine {

	boolean isAvailable();

	void load(Path file, HttpSender sender);

	/** Calls a script function with JSON-string arguments; null on any error. */
	String callJson(String functionName, String... jsonArguments);

	void close();

	String lastError();
}
