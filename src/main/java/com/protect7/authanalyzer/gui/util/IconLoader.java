package com.protect7.authanalyzer.gui.util;

import javax.swing.ImageIcon;

import com.protect7.authanalyzer.util.ThemeHelper;

/**
 * Loads image icons with a dark-mode variant when one exists.
 *
 * Dark-mode variants are generated from the original assets
 * ({@code name_dark.ext}) and are used when the current look and feel renders a
 * dark background. Otherwise the original asset is used.
 */
public final class IconLoader {

	private IconLoader() {
	}

	public static ImageIcon getIcon(String resourceName) {
		if (ThemeHelper.isDarkMode() && ThemeHelper.darkVariantExists(resourceName)) {
			return new ImageIcon(
					IconLoader.class.getClassLoader().getResource(ThemeHelper.darkVariantName(resourceName)));
		}
		return new ImageIcon(IconLoader.class.getClassLoader().getResource(resourceName));
	}
}
