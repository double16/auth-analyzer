package com.protect7.authanalyzer.gui.util;

import java.beans.PropertyChangeListener;
import javax.swing.JDialog;
import javax.swing.UIManager;
import com.protect7.authanalyzer.util.ThemeAware;
import com.protect7.authanalyzer.util.ThemeHelper;

/**
 * A {@link JDialog} that re-applies the current theme when Burp's look and feel
 * changes while it is open. The listener is removed when the dialog is
 * disposed.
 *
 * <p>
 * The subtree refresh is driven through {@link ThemeHelper#refreshThemeTree},
 * which calls {@link #refreshTheme()} on every theme-aware component in the
 * tree (including the dialog itself). To refresh theme-aware state owned
 * directly by the dialog (e.g. button icons), override {@link #refreshTheme()}
 * and let its children keep their own refresh.
 */
public class ThemeAwareDialog extends JDialog implements ThemeAware {

	private static final long serialVersionUID = -2747782712297103454L;

	private final PropertyChangeListener themeChangeListener = evt -> {
		if ("lookAndFeel".equals(evt.getPropertyName()) && isShowing()) {
			ThemeHelper.refreshThemeTree(this);
		}
	};

	protected ThemeAwareDialog() {
		UIManager.addPropertyChangeListener(themeChangeListener);
	}

	@Override
	public void dispose() {
		UIManager.removePropertyChangeListener(themeChangeListener);
		super.dispose();
	}

	@Override
	public void refreshTheme() {
		// The subtree refresh is driven by the caller (see class javadoc). The dialog
		// itself owns no theme-aware state beyond its children.
	}
}
