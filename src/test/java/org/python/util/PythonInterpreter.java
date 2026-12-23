package org.python.util;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Test double for the Burp-provided Jython interpreter, used only by
 * ReflectedJythonEngine tests.
 */
public class PythonInterpreter {

	public static final List<String> EXECUTED_FILES = new ArrayList<>();
	public static final Map<String, Object> BINDINGS = new HashMap<>();
	public static boolean failExecFile;
	public static String evalResult;

	public PythonInterpreter() {
	}

	public void execfile(String path) {
		if (failExecFile) {
			throw new RuntimeException("execfile boom");
		}
		EXECUTED_FILES.add(path);
	}

	public Object eval(String expression) {
		if ("raise_error()".equals(expression)) {
			throw new RuntimeException("eval boom");
		}
		if ("return_none()".equals(expression)) {
			return new org.python.core.PyNone();
		}
		return evalResult;
	}

	public void set(String name, Object value) {
		BINDINGS.put(name, value);
	}
}
