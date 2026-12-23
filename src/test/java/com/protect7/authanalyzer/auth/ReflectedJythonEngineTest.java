package com.protect7.authanalyzer.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.python.core.Py;
import org.python.util.PythonInterpreter;

import java.nio.file.Files;
import java.nio.file.Path;

public class ReflectedJythonEngineTest {

	private Path script;

	@Before
	public void setUp() throws Exception {
		script = Files.createTempFile("flow", ".py");
		Files.writeString(script, "# fake\n");
		PythonInterpreter.EXECUTED_FILES.clear();
		PythonInterpreter.BINDINGS.clear();
		PythonInterpreter.failExecFile = false;
		PythonInterpreter.evalResult = "42";
	}

	@After
	public void tearDown() {
		PythonInterpreter.failExecFile = false;
		PythonInterpreter.evalResult = "42";
		PythonInterpreter.BINDINGS.clear();
	}

	@Test
	public void isAvailableWhenFakeRuntimeOnClasspath() {
		assertTrue(new ReflectedJythonEngine().isAvailable());
	}

	@Test
	public void loadExecutesFileAndBindsSender() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		HttpSender sender = json -> "sent";
		engine.load(script, sender);
		assertTrue(PythonInterpreter.EXECUTED_FILES.contains(script.toAbsolutePath().toString()));
		assertTrue(String.valueOf(PythonInterpreter.BINDINGS.get("auth_send_request")).startsWith("py:"));
		assertNull(engine.lastError());
	}

	@Test
	public void loadWithoutSenderSkipsBinding() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		engine.load(script, null);
		assertFalse(PythonInterpreter.BINDINGS.containsKey("auth_send_request"));
		assertTrue(PythonInterpreter.EXECUTED_FILES.contains(script.toAbsolutePath().toString()));
	}

	@Test
	public void loadFailureRecordsErrorAndThrows() {
		PythonInterpreter.failExecFile = true;
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		IllegalStateException ex = assertThrows(IllegalStateException.class, () -> engine.load(script, null));
		assertTrue(ex.getMessage().contains("Failed to load Jython file"));
		assertTrue(engine.lastError().contains("execfile boom"));
	}

	@Test
	public void loadRejectsNullFile() {
		assertThrows(NullPointerException.class, () -> new ReflectedJythonEngine().load(null, null));
	}

	@Test
	public void callJsonBindsArgumentsAndReturnsConvertedResult() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		engine.load(script, null);
		assertEquals("42", engine.callJson("get_config"));
		assertEquals("42", engine.callJson("extract_session", "{\"a\":1}", "{\"b\":2}"));
		assertEquals("{\"a\":1}", PythonInterpreter.BINDINGS.get("arg0"));
		assertEquals("{\"b\":2}", PythonInterpreter.BINDINGS.get("arg1"));
	}

	@Test
	public void callJsonWithoutLoadReturnsNullAndRecordsError() {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		assertNull(engine.callJson("get_config"));
		assertEquals("Jython script is not loaded", engine.lastError());
		assertNull(engine.callJson(null));
		assertNull(engine.callJson("  "));
	}

	@Test
	public void callJsonPyNoneAndEvalFailureReturnNull() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		engine.load(script, null);
		// Expression "return_none()" is built from function name; use a function whose
		// call text is not special:
		// evalResult drives the default path; PyNone is returned when eval returns it
		// via return_none call.
		assertNull(engine.callJson("return_none"));
		assertNull(engine.callJson("raise_error"));
		assertTrue(engine.lastError().contains("eval boom"));
	}

	@Test
	public void closeClearsInterpreter() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		engine.load(script, null);
		engine.close();
		assertNull(engine.callJson("get_config"));
	}

	@Test
	public void pyDoubleConvertsStringsAndNulls() {
		assertEquals("x", Py.tojava("x", String.class));
		assertEquals("7", Py.tojava(7, String.class));
		assertNull(Py.tojava(null, String.class));
	}

	@Test
	public void callJsonWithLoadedEngineRejectsNullAndBlankNames() throws Exception {
		ReflectedJythonEngine engine = new ReflectedJythonEngine();
		engine.load(script, null);
		assertNull(engine.callJson(null));
		assertNull(engine.callJson("  "));
		assertEquals("Jython script is not loaded", engine.lastError());
	}

	@Test
	public void callJsonNullEvalResultReturnsNull() throws Exception {
		PythonInterpreter.evalResult = null;
		try {
			ReflectedJythonEngine engine = new ReflectedJythonEngine();
			engine.load(script, null);
			assertNull(engine.callJson("get_config"));
		} finally {
			PythonInterpreter.evalResult = "42";
		}
	}

	@Test
	public void describeHandlesNullCauseNullMessageAndBlankMessage() throws Exception {
		java.lang.reflect.Method describe = ReflectedJythonEngine.class.getDeclaredMethod("describe", Exception.class);
		describe.setAccessible(true);
		assertEquals("RuntimeException", describe.invoke(null, new RuntimeException()));
		assertEquals("RuntimeException", describe.invoke(null, new RuntimeException("  ")));
		assertEquals("RuntimeException: boom", describe.invoke(null, new RuntimeException("boom")));
		assertEquals("IllegalStateException: wrapped",
				describe.invoke(null, new RuntimeException("outer", new IllegalStateException("wrapped"))));
	}
}
