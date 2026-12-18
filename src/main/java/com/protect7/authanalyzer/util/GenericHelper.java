package com.protect7.authanalyzer.util;

import java.awt.Color;
import java.awt.Component;
import java.awt.Frame;
import javax.swing.JFrame;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.gui.main.ConfigurationPanel;
import com.protect7.authanalyzer.gui.main.MainPanel;
import com.protect7.authanalyzer.util.Setting.Item;

public class GenericHelper {

	public static void repeatRequests(HttpRequestResponse[] messages, ConfigurationPanel configurationPanel) {
		if (configurationPanel.isPaused()) {
			configurationPanel.pauseButtonPressed();
		}
		if (!CurrentConfig.getCurrentConfig().isRunning()) {
			configurationPanel.startStopButtonPressed();
		}
		if (CurrentConfig.getCurrentConfig().isRunning()) {
			boolean applyFilters = Setting.getValueAsBoolean(Item.APPLY_FILTER_ON_MANUAL_REPEAT);
			for (HttpRequestResponse message : messages) {
				boolean isFiltered = false;
				if (applyFilters) {
					HttpRequestResponse msg = message;
					for (int i = 0; i < CurrentConfig.getCurrentConfig().getRequestFilterList().size(); i++) {
						RequestFilter filter = CurrentConfig.getCurrentConfig().getRequestFilterAt(i);
						if (filter.filterRequest(ToolType.PROXY, msg.request(), msg.response())) {
							isFiltered = true;
							break;
						}
					}
				}
				if (!isFiltered) {
					CurrentConfig.getCurrentConfig().performAuthAnalyzerRequest(message);
				}
			}
		}
	}

	public static void uiUpdateAnimation(Component component, Color animationColor) {
		if (component == null) {
			return;
		}
		Runnable animate = () -> {
			Color foregroundColor = component.getForeground();
			if (foregroundColor != null && foregroundColor.getRGB() != animationColor.getRGB()) {
				component.setForeground(animationColor);
				Timer timer = new Timer(5000, e -> component.setForeground(foregroundColor));
				timer.setRepeats(false);
				timer.start();
			}
		};
		if (SwingUtilities.isEventDispatchThread()) {
			animate.run();
		} else {
			SwingUtilities.invokeLater(animate);
		}
	}

	public static void animateBurpExtensionTab() {
		if (SwingUtilities.isEventDispatchThread()) {
			animateBurpExtensionTabOnEDT();
		} else {
			SwingUtilities.invokeLater(() -> animateBurpExtensionTabOnEDT());
		}
	}

	private static void animateBurpExtensionTabOnEDT() {
		MainPanel mainPanel = AuthAnalyzerExtension.mainPanel;
		if (mainPanel != null && mainPanel.getParent() != null
				&& mainPanel.getParent() instanceof JTabbedPane burpTabbedPane) {
			for (int i = 0; i < burpTabbedPane.getTabCount(); i++) {
				if (burpTabbedPane.getTitleAt(i).equals(Globals.EXTENSION_NAME)) {
					Color animationColor = new Color(240, 110, 0);
					Color currentColor = burpTabbedPane.getForegroundAt(i);
					final int id = i;
					if (currentColor != null && currentColor.getRGB() != animationColor.getRGB()) {
						burpTabbedPane.setBackgroundAt(i, animationColor);
						Timer timer = new Timer(5000, e -> {
							// JTabbedPane Title Color must be changed with 'setBackgorundAt' for some
							// reason
							burpTabbedPane.setBackgroundAt(id, currentColor);
						});
						timer.setRepeats(false);
						timer.start();
					}
				}
			}
		}
	}

	public static Color getErrorBgColor() {
		return new Color(255, 102, 102);
	}

	public static String getArrayAsString(String[] array) {
		StringBuilder arrayAsString = new StringBuilder();
		if (array != null) {
			for (String arrayPart : array) {
				if (arrayAsString.toString().isEmpty()) {
					arrayAsString = new StringBuilder(arrayPart);
				} else {
					arrayAsString.append(", ").append(arrayPart);
				}
			}
		}
		return arrayAsString.toString();
	}

	public static JFrame getBurpFrame() {
		for (Frame f : Frame.getFrames()) {
			if (isBurpSuiteFrame(f.isVisible(), f.getTitle())) {
				return (JFrame) f;
			}
		}
		return null;
	}

	// Package-private for unit testing: the frame matching logic is decoupled from
	// the live frame list
	static boolean isBurpSuiteFrame(boolean visible, String title) {
		return visible && title.startsWith("Burp Suite");
	}
}
