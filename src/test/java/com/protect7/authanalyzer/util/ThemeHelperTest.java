package com.protect7.authanalyzer.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.awt.Color;
import javax.swing.JPanel;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class ThemeHelperTest {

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
	public void fallsBackToLightWhenNoThemeProviderIsRegistered() {
		assertFalse(ThemeHelper.isDarkMode());
	}

	@Test
	public void fallsBackToLightWhenProviderReturnsNull() {
		ThemeHelper.setThemeProvider(() -> null);
		assertFalse(ThemeHelper.isDarkMode());
	}

	@Test
	public void fallsBackToLightWhenProviderThrows() {
		ThemeHelper.setThemeProvider(() -> {
			throw new IllegalStateException("theme unavailable");
		});
		assertFalse(ThemeHelper.isDarkMode());
	}

	@Test
	public void isDarkModeFollowsProvider() {
		useDarkMode();
		assertTrue(ThemeHelper.isDarkMode());
		useLightMode();
		assertFalse(ThemeHelper.isDarkMode());
	}

	@Test
	public void errorColorIsPinkInLightModeAndDarkRedInDarkMode() {
		useLightMode();
		Color light = ThemeHelper.getErrorBgColor();
		assertEquals(255, light.getRed());
		assertEquals(102, light.getGreen());
		useDarkMode();
		assertEquals(new Color(0x7a, 0x2e, 0x2e), ThemeHelper.getErrorBgColor());
	}

	@Test
	public void bandingColorIsSubtleAndVisibleInDarkMode() {
		useLightMode();
		assertEquals(200, ThemeHelper.getBandingColor().getRed());
		useDarkMode();
		Color dark = ThemeHelper.getBandingColor();
		assertEquals(255, dark.getRed());
		assertTrue(dark.getAlpha() > 0 && dark.getAlpha() <= 40);
	}

	@Test
	public void statusTintsAreMoreOpaqueInDarkMode() {
		useLightMode();
		assertEquals(80, ThemeHelper.getStatusTint(255, 51, 51).getAlpha());
		useDarkMode();
		assertEquals(110, ThemeHelper.getStatusTint(255, 51, 51).getAlpha());
	}

	@Test
	public void pendingRequestsColorIsStrongerOrangeInDarkMode() {
		useLightMode();
		assertEquals(new Color(240, 110, 0), ThemeHelper.getPendingRequestsColor());
		useDarkMode();
		assertEquals(new Color(255, 150, 60), ThemeHelper.getPendingRequestsColor());
	}

	@Test
	public void tabHighlightUsesBlackTextOnOrange() {
		assertEquals(240, ThemeHelper.getTabHighlightColor().getRed());
		assertEquals(110, ThemeHelper.getTabHighlightColor().getGreen());
		assertEquals(0, ThemeHelper.getTabHighlightColor().getBlue());
		assertEquals(Color.black, ThemeHelper.getTabHighlightTextColor());
	}

	@Test
	public void htmlStatusColorReturnsBaseNamesInLightModeAndBrightColorsInDarkMode() {
		useLightMode();
		assertEquals("green", ThemeHelper.getHtmlStatusColor("green"));
		assertEquals("red", ThemeHelper.getHtmlStatusColor("red"));
		assertEquals("orange", ThemeHelper.getHtmlStatusColor("orange"));
		assertEquals("blue", ThemeHelper.getHtmlStatusColor("blue"));
		useDarkMode();
		assertEquals("#4ade80", ThemeHelper.getHtmlStatusColor("green"));
		assertEquals("#ff7b72", ThemeHelper.getHtmlStatusColor("red"));
		assertEquals("#ffb44a", ThemeHelper.getHtmlStatusColor("orange"));
		assertEquals("#79b8ff", ThemeHelper.getHtmlStatusColor("blue"));
	}

	@Test
	public void htmlStatusColorFallsBackForUnknownHue() {
		useLightMode();
		assertEquals("yellow", ThemeHelper.getHtmlStatusColor("yellow"));
		useDarkMode();
		assertEquals("yellow", ThemeHelper.getHtmlStatusColor("yellow"));
	}

	@Test
	public void statusForegroundColorAdaptsToTheme() {
		useLightMode();
		assertEquals(255, ThemeHelper.getStatusForegroundColor("red").getRed());
		useDarkMode();
		assertEquals(0xff, ThemeHelper.getStatusForegroundColor("red").getRed());
		assertEquals(0x7b, ThemeHelper.getStatusForegroundColor("red").getGreen());
		assertEquals(new Color(0x4a, 0xde, 0x80), ThemeHelper.getStatusForegroundColor("green"));
		useLightMode();
		assertEquals(new Color(0, 0x99, 0), ThemeHelper.getStatusForegroundColor("green"));
	}

	@Test
	public void darkVariantNameAppendsDarkSuffixBeforeExtension() {
		assertEquals("loader_dark.gif", ThemeHelper.darkVariantName("loader.gif"));
		assertEquals("settings_dark.png", ThemeHelper.darkVariantName("settings.png"));
		assertEquals("p7_logo_dark.png", ThemeHelper.darkVariantName("p7_logo.png"));
	}

	@Test
	public void darkVariantNameReturnsNullForNamesWithoutExtension() {
		assertEquals(null, ThemeHelper.darkVariantName("no-extension"));
		assertEquals(null, ThemeHelper.darkVariantName(null));
	}

	@Test
	public void darkVariantExistsFindsBundledAssets() {
		assertTrue(ThemeHelper.darkVariantExists("delete.png"));
		assertTrue(ThemeHelper.darkVariantExists("erase.png"));
		assertTrue(ThemeHelper.darkVariantExists("filter.png"));
		assertTrue(ThemeHelper.darkVariantExists("info_icon.png"));
		assertTrue(ThemeHelper.darkVariantExists("loader.gif"));
		assertTrue(ThemeHelper.darkVariantExists("refresh.png"));
		assertTrue(ThemeHelper.darkVariantExists("settings.png"));
		assertTrue(ThemeHelper.darkVariantExists("p7_logo.png"));
	}

	@Test
	public void darkVariantExistsIsFalseForMissingAsset() {
		assertFalse(ThemeHelper.darkVariantExists("does_not_exist.png"));
	}

	@Test
	public void placeholdersAndBorderColorsAreThemeAware() {
		useLightMode();
		assertEquals(Color.LIGHT_GRAY, ThemeHelper.getBorderColor());
		assertEquals(Color.GRAY, ThemeHelper.getPlaceholderColor());
		useDarkMode();
		assertEquals(0x44, ThemeHelper.getBorderColor().getRed());
		assertEquals(0x99, ThemeHelper.getPlaceholderColor().getRed());
	}

	@Test
	public void markedTintsAreThemeIndependent() {
		useLightMode();
		assertNotNull(ThemeHelper.getMarkedTint());
		assertNotNull(ThemeHelper.getMarkedSelectedTint());
		useDarkMode();
		assertEquals(new Color(255, 255, 0, 120), ThemeHelper.getMarkedTint());
		assertEquals(new Color(210, 210, 0, 120), ThemeHelper.getMarkedSelectedTint());
	}
	@Test
	public void refreshThemeTreeCallsRefreshThemeOnEveryThemeAwareComponent() {
		CountingThemeAware root = new CountingThemeAware();
		CountingThemeAware childAware = new CountingThemeAware();
		JPanel plain = new JPanel();
		root.add(plain);
		root.add(childAware);

		ThemeHelper.refreshThemeTree(root);

		assertEquals(1, root.refreshCount);
		assertEquals(1, childAware.refreshCount);
	}

	@Test
	public void refreshThemeTreeHandlesNullRoot() {
		ThemeHelper.refreshThemeTree(null);
	}

	@Test
	public void refreshThemeTreeRefreshesDeeplyNestedComponents() {
		JPanel root = new JPanel();
		JPanel level1 = new JPanel();
		JPanel level2 = new JPanel();
		CountingThemeAware leaf = new CountingThemeAware();
		level2.add(leaf);
		level1.add(level2);
		root.add(level1);

		ThemeHelper.refreshThemeTree(root);

		assertEquals(1, leaf.refreshCount);
	}

	@Test
	public void refreshThemeTreeSkipsNonThemeAwareComponents() {
		JPanel root = new JPanel();
		CountingThemeAware awareness = new CountingThemeAware();
		JPanel plain = new JPanel();
		root.add(plain);
		root.add(awareness);

		ThemeHelper.refreshThemeTree(root);

		assertEquals(1, awareness.refreshCount);
	}
}

class CountingThemeAware extends JPanel implements ThemeAware {

	int refreshCount = 0;

	@Override
	public void refreshTheme() {
		refreshCount++;
	}
}
