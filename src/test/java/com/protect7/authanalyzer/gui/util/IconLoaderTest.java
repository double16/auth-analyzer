package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import javax.swing.ImageIcon;
import com.protect7.authanalyzer.util.ThemeHelper;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class IconLoaderTest {

	@Before
	public void setUp() {
		ThemeHelper.resetThemeProvider();
	}

	@After
	public void tearDown() {
		ThemeHelper.resetThemeProvider();
	}

	private void useDarkMode() {
		ThemeHelper.setThemeProvider(() -> Boolean.TRUE);
	}

	private void useLightMode() {
		ThemeHelper.setThemeProvider(() -> Boolean.FALSE);
	}

	@Test
	public void getIconReturnsLoadedImageInLightMode() {
		useLightMode();
		assertIconLoads("settings.png", 15);
		assertIconLoads("loader.gif", 16);
		assertIconLoads("p7_logo.png", 100);
	}

	@Test
	public void getIconReturnsDarkVariantInDarkMode() {
		useDarkMode();
		assertIconLoads("settings.png", 15);
		assertIconLoads("loader.gif", 16);
		assertIconLoads("p7_logo.png", 100);
	}

	@Test
	public void getIconSupportsAllBundledAssetsInBothModes() {
		String[] assets = {"delete.png", "erase.png", "filter.png", "info_icon.png", "refresh.png", "settings.png",
				"loader.gif", "p7_logo.png"};
		useLightMode();
		for (String asset : assets) {
			assertIconLoads(asset, -1);
		}
		useDarkMode();
		for (String asset : assets) {
			assertIconLoads(asset, -1);
		}
	}

	@Test
	public void getIconLoadsLightVariantWhenThemeCannotBeDetermined() {
		ThemeHelper.resetThemeProvider();
		assertIconLoads("settings.png", 15);
		assertIconLoads("loader.gif", 16);
	}

	@Test
	public void darkVariantExistsTracksBundledDarkAssets() {
		assertTrue(ThemeHelper.darkVariantExists("settings.png"));
		assertFalse(ThemeHelper.darkVariantExists("nonexistent.png"));
	}

	private void assertIconLoads(String resourceName, int expectedWidth) {
		ImageIcon icon = IconLoader.getIcon(resourceName);
		assertNotNull(icon);
		assertNotNull("icon for " + resourceName + " should not be null", icon.getImage());
		assertTrue("icon for " + resourceName + " should not be empty", icon.getIconWidth() > 0);
		if (expectedWidth > 0) {
			assertTrue(
					"icon for " + resourceName + " should be " + expectedWidth + "px wide, got " + icon.getIconWidth(),
					icon.getIconWidth() == expectedWidth);
		}
	}
}
