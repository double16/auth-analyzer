package org.python.core;

/** Test double for the Burp-provided Jython Py bridge. */
public class Py {

	public static Object java2py(Object value) {
		return "py:" + value;
	}

	public static Object tojava(Object value, Class<?> type) {
		if (value instanceof String string) {
			return string;
		}
		return value == null ? null : String.valueOf(value);
	}
}
