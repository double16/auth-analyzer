package com.protect7.authanalyzer.gui.entity;

import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Font;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.ImageIcon;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import com.protect7.authanalyzer.entities.MatchAndReplace;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.GenericHelper;
import com.protect7.authanalyzer.util.ThemeAware;
import com.protect7.authanalyzer.util.ThemeHelper;
import com.protect7.authanalyzer.gui.util.IconLoader;

public class StatusPanel extends JPanel implements ThemeAware {

	private final JLabel headerLabel = boldLabel("Header(s) to Replace");
	private final JTextArea headerToReplaceValue = plainTextArea();
	private final JLabel headerRemoveLabel = boldLabel("Header(s) to Remove");
	private final JTextArea headerToRemoveValue = plainTextArea();
	private final JLabel amountOfFilteredRequestsLabel = new JLabel("");
	private volatile boolean running = true;
	private final HashMap<String, JTextArea> tokenLabelMap = new HashMap<>();
	private final HashMap<String, Token> tokenMap = new HashMap<>();
	private final HashMap<String, JButton> refreshButtonMap = new HashMap<>();
	private final HashMap<String, JButton> eraseButtonMap = new HashMap<>();
	private int amountOfFilteredRequests = 0;
	private ImageIcon refreshIcon = IconLoader.getIcon("refresh.png");
	private ImageIcon eraseIcon = IconLoader.getIcon("erase.png");
	private JButton onOffButton;

	private static final long serialVersionUID = -4518448060103739997L;

	public void init(Session session) {
		removeAll();
		tokenLabelMap.clear();
		refreshButtonMap.clear();
		eraseButtonMap.clear();
		amountOfFilteredRequests = 0;
		setLayout(new GridBagLayout());
		tokenMap.clear();
		GridBagConstraints c = new GridBagConstraints();
		c.gridy = 0;
		c.gridx = 0;
		c.anchor = GridBagConstraints.WEST;
		c.insets = new Insets(10, 0, 0, 0);
		add(headerLabel, c);

		c.gridx = 1;
		c.anchor = GridBagConstraints.NORTH;
		amountOfFilteredRequestsLabel.setText("");
		add(amountOfFilteredRequestsLabel, c);

		c.gridwidth = 2;
		c.gridx = 2;
		c.anchor = GridBagConstraints.WEST;
		onOffButton = new JButton(sessionStartedText());
		if (!running) {
			onOffButton.setText(sessionPausedText());
		}
		onOffButton.addActionListener(e -> {
			if (running) {
				onOffButton.setText(sessionPausedText());
				running = false;
			} else {
				onOffButton.setText(sessionStartedText());
				running = true;
			}
		});
		add(onOffButton, c);

		c.gridwidth = 4;
		c.gridx = 0;
		c.gridy++;
		c.insets = new Insets(5, 0, 0, 0);
		add(headerToReplaceValue, c);
		updateHeadersToReplace(session);

		if (session.isRemoveHeaders()) {
			c.gridy++;
			c.insets = new Insets(10, 0, 0, 0);
			add(headerRemoveLabel, c);
			c.insets = new Insets(5, 0, 0, 0);
			c.gridy++;
			add(headerToRemoveValue, c);
			if (session.getHeadersToRemove().isEmpty()) {
				headerToRemoveValue.setText("No Headers specified");
			} else {
				headerToRemoveValue.setText(format(session.getHeadersToRemove(), session));
			}
		}

		c.insets = new Insets(10, 0, 0, 0);
		c.gridy++;
		c.fill = GridBagConstraints.HORIZONTAL;
		if (session.getTokens().isEmpty()) {
			JLabel dummyLabel = new JLabel(" ");
			c.gridwidth = 2;
			c.gridx = 0;
			add(dummyLabel, c);
		}
		for (Token token : session.getTokens()) {
			c.gridwidth = 2;
			c.gridx = 0;
			c.anchor = GridBagConstraints.WEST;
			JTextArea tokenLabel = plainTextArea();
			tokenLabel.setText(getTokenText(token));
			tokenLabelMap.put(token.getName(), tokenLabel);
			tokenMap.put(token.getName(), token);
			add(tokenLabel, c);
			if (token.isAutoExtract() || token.isFromToString()) {
				c.gridx = 2;
				c.gridwidth = 1;
				c.fill = GridBagConstraints.NONE;
				JButton renewButton = new JButton(refreshIcon);
				renewButton.setToolTipText("Refresh Value");
				refreshButtonMap.put(token.getName(), renewButton);
				if (token.getRequestResponse() == null) {
					renewButton.setEnabled(false);
				}
				renewButton.addActionListener(e -> {
					if (token.getRequestResponse() != null) {
						CurrentConfig.getCurrentConfig().performAuthAnalyzerRequest(token.getRequestResponse());
					}
				});
				add(renewButton, c);
				JButton eraseButton = new JButton(eraseIcon);
				eraseButton.setToolTipText("Erase Value");
				eraseButtonMap.put(token.getName(), eraseButton);
				if (token.getValue() == null) {
					eraseButton.setEnabled(false);
				}
				eraseButton.addActionListener(e -> {
					token.setValue(null);
					updateTokenStatus(token);
				});
				c.insets = new Insets(10, 10, 0, 0);
				c.gridx = 3;
				add(eraseButton, c);
				c.insets = new Insets(10, 0, 0, 0);
			}
			c.gridy++;
		}
		if (!session.getMatchAndReplaceList().isEmpty()) {
			c.gridwidth = 2;
			c.gridx = 0;
			JLabel matchLabel = boldLabel("Match:");
			add(matchLabel, c);
			c.gridx = 1;
			JLabel replaceLabel = boldLabel("Replace:");
			add(replaceLabel, c);
			c.gridy++;
			c.insets = new Insets(5, 0, 0, 0);
		}
		for (MatchAndReplace matchAndReplace : session.getMatchAndReplaceList()) {
			c.gridx = 0;
			add(new JLabel(formatMatchAndReplaceText(matchAndReplace.match())), c);
			c.gridx = 1;
			add(new JLabel(formatMatchAndReplaceText(matchAndReplace.replace())), c);
			c.gridy++;
		}
	}

	private String sessionStartedText() {
		return "\uD83D\uDFE2 Session Running";
	}

	private String sessionPausedText() {
		return "\uD83D\uDFE0 Session Paused";
	}

	private String getTokenText(Token token) {
		String tokenInfo = "";
		if (token.isAutoExtract()) {
			tokenInfo = "Auto Extract Value";
		}
		if (token.isStaticValue()) {
			tokenInfo = "Static Value";
		}
		if (token.isFromToString()) {
			tokenInfo = "Extract value from[" + token.getGrepFromString() + "] to [" + token.getGrepToString() + "]";
		}
		if (token.isPromptForInput()) {
			tokenInfo = "Prompt for Input";
		}
		if (token.isRemove()) {
			tokenInfo = "Remove Parameter";
		}
		if (token.isAutoExtract() || token.isFromToString()) {
			if (token.getValue() != null) {
				SimpleDateFormat sdf = new SimpleDateFormat("HH:mm:ss");
				String timestap = sdf.format(new Date());
				tokenInfo += " - Last extracted at " + timestap;
			}
		}
		String tokenValue;
		if (token.isRemove()) {
			tokenValue = "Value: [Remove Parameter]";
		} else if (token.getValue() != null) {
			String value;
			if (token.getValue().length() > 80) {
				value = token.getValue().substring(0, 80) + "...";
			} else {
				value = token.getValue();
			}
			tokenValue = "Value: " + value;
		} else {
			tokenValue = "Value: null";
		}
		return token.getName() + " (" + tokenInfo + ")\n" + tokenValue;
	}

	// Refreshes the displayed "Header(s) to Replace" of a running session (e.g.
	// taken over from a PwnFox container)
	public void updateHeadersToReplace(Session session) {
		Runnable update = () -> updateHeadersToReplaceOnEDT(session);
		if (SwingUtilities.isEventDispatchThread()) {
			update.run();
		} else {
			SwingUtilities.invokeLater(update);
		}
	}

	private void updateHeadersToReplaceOnEDT(Session session) {
		if (session.getHeadersToReplace().isEmpty()) {
			headerLabel.setText("                                  ");// Set ugly placeholder to keep match and replace
			// distance
			headerToReplaceValue.setVisible(false);
		} else {
			headerToReplaceValue.setText(format(session.getHeadersToReplace(), session));
			headerLabel.setText("Header(s) to Replace");
			headerToReplaceValue.setVisible(true);
		}
		revalidate();
		repaint();
	}

	private static String format(String text, Session session) {
		StringBuilder plainText = new StringBuilder();
		for (String line : text.split("\n")) {
			if (plainText.length() > 0) {
				plainText.append("\n");
			}
			int maxLength = 100;
			if (line.length() > maxLength) {
				plainText.append(line, 0, maxLength).append("...");
			} else {
				plainText.append(line);
			}
		}
		return plainText.toString();
	}

	private static JLabel boldLabel(String text) {
		JLabel label = new JLabel(text);
		label.setFont(label.getFont().deriveFont(Font.BOLD));
		return label;
	}

	private static JTextArea plainTextArea() {
		JTextArea area = new JTextArea();
		area.setEditable(false);
		area.setLineWrap(true);
		area.setWrapStyleWord(true);
		area.setOpaque(false);
		area.setBorder(BorderFactory.createEmptyBorder());
		area.setColumns(60);
		return area;
	}

	private String formatMatchAndReplaceText(String text) {
		if (text.length() > 18) {
			return text.substring(0, 15) + "...";
		}
		return text;
	}

	public boolean isRunning() {
		return running;
	}

	public void incrementAmountOfFitleredRequests() {
		Runnable increment = () -> {
			amountOfFilteredRequests++;
			amountOfFilteredRequestsLabel.setText("Amount of Filtered Requests: " + amountOfFilteredRequests);
			GenericHelper.uiUpdateAnimation(amountOfFilteredRequestsLabel, ThemeHelper.getStatusForegroundColor("red"));
		};
		if (SwingUtilities.isEventDispatchThread()) {
			increment.run();
		} else {
			SwingUtilities.invokeLater(increment);
		}
	}

	public void updateTokenStatus(Token token) {
		Runnable update = () -> {
			JTextArea tokenLabel = tokenLabelMap.get(token.getName());
			if (tokenLabel == null) {
				return;
			}
			tokenLabel.setText(getTokenText(token));
			GenericHelper.uiUpdateAnimation(tokenLabel, ThemeHelper.getStatusForegroundColor("green"));
			if (token.getValue() != null) {
				if (refreshButtonMap.get(token.getName()) != null) {
					refreshButtonMap.get(token.getName()).setEnabled(true);
				}
				if (eraseButtonMap.get(token.getName()) != null) {
					eraseButtonMap.get(token.getName()).setEnabled(true);
				}
			}
		};
		if (SwingUtilities.isEventDispatchThread()) {
			update.run();
		} else {
			SwingUtilities.invokeLater(update);
		}
	}

	@Override
	public void refreshTheme() {
		refreshIcon = IconLoader.getIcon("refresh.png");
		eraseIcon = IconLoader.getIcon("erase.png");
		if (onOffButton != null) {
			onOffButton.setText(running ? sessionStartedText() : sessionPausedText());
		}
		for (JButton button : refreshButtonMap.values()) {
			button.setIcon(refreshIcon);
		}
		for (JButton button : eraseButtonMap.values()) {
			button.setIcon(eraseIcon);
		}
		for (Map.Entry<String, Token> entry : tokenMap.entrySet()) {
			JTextArea tokenLabel = tokenLabelMap.get(entry.getKey());
			if (tokenLabel != null) {
				tokenLabel.setText(getTokenText(entry.getValue()));
			}
		}
	}
}
