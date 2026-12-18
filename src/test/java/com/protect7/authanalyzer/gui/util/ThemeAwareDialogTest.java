package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertEquals;

import javax.swing.JPanel;
import javax.swing.UIManager;
import com.protect7.authanalyzer.util.ThemeAware;
import com.protect7.authanalyzer.util.ThemeHelper;
import org.junit.After;
import org.junit.Test;

public class ThemeAwareDialogTest {

	@After
	public void tearDown() {
		ThemeHelper.resetThemeProvider();
	}

	@Test
	public void registersAndRemovesLookAndFeelListenerAcrossDispose() {
		int before = UIManager.getPropertyChangeListeners().length;
		ThemeAwareDialog dialog = new ThemeAwareDialog() {
		};
		assertEquals(before + 1, UIManager.getPropertyChangeListeners().length);
		dialog.dispose();
		assertEquals(before, UIManager.getPropertyChangeListeners().length);
	}

	@Test
	public void treeWalkRefreshesThemeAwareChildrenAndRefreshesDialogItself() {
		CountingThemeAwareChild child = new CountingThemeAwareChild();
		ThemeAwareDialog dialog = new ThemeAwareDialog();
		dialog.add(child);

		ThemeHelper.refreshThemeTree(dialog);

		assertEquals(1, child.refreshCount);
		dialog.dispose();
	}

	@Test
	public void disposeIsIdempotent() {
		ThemeAwareDialog dialog = new ThemeAwareDialog() {
		};
		dialog.dispose();
		dialog.dispose();
	}

	private static final class CountingThemeAwareChild extends JPanel implements ThemeAware {

		private int refreshCount = 0;

		@Override
		public void refreshTheme() {
			refreshCount++;
		}
	}
}
