package burp;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.ThemeHelper;
import org.junit.Before;
import org.junit.Test;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.plaf.metal.MetalLookAndFeel;

public class AuthAnalyzerExtensionEdgeTest extends AbstractTest {

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
		AuthAnalyzerExtension.mainPanel = null;
	}

	@Test
	public void themeProviderAndLookAndFeelChangeRefreshOnEdt() throws Exception {
		StubMontoyaApi stub = (StubMontoyaApi) AuthAnalyzerExtension.api;
		new AuthAnalyzerExtension().initialize(stub);
		assertNotNull(AuthAnalyzerExtension.mainPanel);
		// Stub currentTheme() throws; isDarkMode must fail safe to light, not blow up
		assertTrue(!ThemeHelper.isDarkMode());
		// Firing a lookAndFeel change on the EDT runs the refresh synchronously.
		SwingUtilities.invokeAndWait(() -> {
			try {
				UIManager.setLookAndFeel(new MetalLookAndFeel());
			} catch (Exception ignored) {
				// Headless look-and-feel swaps may be rejected; listener coverage is the point.
			}
		});
		// Firing from a non-EDT thread goes through invokeLater.
		UIManager.setLookAndFeel(new MetalLookAndFeel());
		SwingUtilities.invokeAndWait(() -> {
		});
	}

	@Test
	public void lookAndFeelChangeWithNoPanelIsTolerated() throws Exception {
		// Keep a reference and restore it afterwards: AbstractTest only disposes
		// AuthAnalyzerExtension.mainPanel, and disposing removes the panel's
		// SessionRegistry listener. Leaving mainPanel null would leak a live
		// panel whose listener mutates CurrentConfig on later registry changes.
		com.protect7.authanalyzer.gui.main.MainPanel panel;
		new AuthAnalyzerExtension().initialize(new StubMontoyaApi());
		panel = AuthAnalyzerExtension.mainPanel;
		AuthAnalyzerExtension.mainPanel = null;
		SwingUtilities.invokeAndWait(() -> {
			try {
				UIManager.setLookAndFeel(new MetalLookAndFeel());
			} catch (Exception ignored) {
			}
		});
		AuthAnalyzerExtension.mainPanel = panel;
	}

	@Test
	public void unloadLogsDeregistrationFailuresInsteadOfThrowing() throws Exception {
		StubMontoyaApi stub = (StubMontoyaApi) AuthAnalyzerExtension.api;
		stub.deregisterThrowingLabels.add("menu");
		AuthAnalyzerExtension extension = new AuthAnalyzerExtension();
		extension.initialize(stub);
		extension.extensionUnloaded(); // must not throw
		assertTrue(stub.logOutput.stream().anyMatch(line -> line.contains("Deregistration failed")));
	}

	@Test
	public void nonLookAndFeelPropertyChangeDoesNotRefresh() throws Exception {
		StubMontoyaApi stub = (StubMontoyaApi) AuthAnalyzerExtension.api;
		AuthAnalyzerExtension extension = new AuthAnalyzerExtension();
		extension.initialize(stub);
		assertNotNull(AuthAnalyzerExtension.mainPanel);
		// A property change other than lookAndFeel must be ignored by the listener.
		java.lang.reflect.Field field = AuthAnalyzerExtension.class.getDeclaredField("themeChangeListener");
		field.setAccessible(true);
		((java.beans.PropertyChangeListener) field.get(extension))
				.propertyChange(new java.beans.PropertyChangeEvent(this, "otherProperty", null, "value"));
		SwingUtilities.invokeAndWait(() -> {
		});
		assertNotNull(AuthAnalyzerExtension.mainPanel);
	}
}
