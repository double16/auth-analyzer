package burp;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.CurrentConfig;

public class AuthAnalyzerExtensionTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		AuthAnalyzerExtension.mainPanel = null;
	}

	@Test
	public void extensionUnloadedDeregistersRegistrationsAndReleasesExecutor() {
		StubMontoyaApi stub = (StubMontoyaApi) AuthAnalyzerExtension.api;
		AuthAnalyzerExtension extension = new AuthAnalyzerExtension();

		extension.initialize(stub);

		assertTrue(stub.registrations.get("contextMenuProvider").isRegistered());
		assertTrue(stub.registrations.get("menu").isRegistered());
		assertTrue(stub.registrations.get("suiteTab").isRegistered());
		assertTrue(stub.registrations.get("httpHandler").isRegistered());
		assertTrue(stub.registrations.get("proxyRequestHandler").isRegistered());

		extension.extensionUnloaded();

		assertFalse(stub.registrations.get("contextMenuProvider").isRegistered());
		assertFalse(stub.registrations.get("menu").isRegistered());
		assertFalse(stub.registrations.get("httpHandler").isRegistered());
		assertFalse(stub.registrations.get("proxyRequestHandler").isRegistered());
		assertFalse(CurrentConfig.getCurrentConfig().isRunning());
		assertTrue(CurrentConfig.getCurrentConfig().getAnalyzerThreadExecutor().isShutdown());
	}

	@Test
	public void extensionUnloadedWithoutInitializeDoesNotThrow() {
		AuthAnalyzerExtension extension = new AuthAnalyzerExtension();

		extension.extensionUnloaded();
	}
}
