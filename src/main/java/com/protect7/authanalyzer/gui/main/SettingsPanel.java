package com.protect7.authanalyzer.gui.main;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import javax.swing.border.EmptyBorder;

import com.protect7.authanalyzer.gui.util.PlaceholderTextField;
import com.protect7.authanalyzer.util.Setting;
import com.protect7.authanalyzer.util.Setting.Item;

/**
 * Global settings formerly shown in the Analyzer tab's Settings dialog.
 *
 * <p>
 * Edits are staged in the controls and only written to persistent storage when
 * {@link #saveSettings()} is invoked. {@link #revertSettings()} restores the
 * controls to the last saved (or initially loaded) values without touching
 * persistent storage. Settings already edited inline on the Sessions tab are
 * excluded here so each setting has a single editor.
 * </p>
 */
public class SettingsPanel extends JPanel {

	private static final long serialVersionUID = 1L;

	private static final EnumSet<Item> EDITED_ON_SESSIONS_TAB = EnumSet.of(Item.USERNAME_CLAIM,
			Item.JYTHON_AUTH_FLOW_FILE, Item.SESSION_KEEPER_TOOLS);

	private final Map<Item, Component> editors = new EnumMap<>(Item.class);
	private EnumMap<Item, String> baseline = new EnumMap<>(Item.class);

	public SettingsPanel() {
		super(new BorderLayout(5, 5));
		setBorder(new EmptyBorder(8, 8, 8, 8));

		// GridBagLayout (not GridLayout) so rows keep their natural height
		// instead of stretching to fill a tall viewport.
		JPanel contentPanel = new JPanel(new GridBagLayout());
		for (Item item : Item.values()) {
			if (!EDITED_ON_SESSIONS_TAB.contains(item)) {
				addSettingElement(contentPanel, item);
			}
		}
		JScrollPane scrollPane = new JScrollPane(contentPanel);
		scrollPane.getVerticalScrollBar().setUnitIncrement(20);
		scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
		add(scrollPane, BorderLayout.CENTER);

		JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
		JButton saveButton = new JButton("Save");
		saveButton.addActionListener(e -> saveSettings());
		JButton revertButton = new JButton("Revert");
		revertButton.addActionListener(e -> revertSettings());
		buttonPanel.add(saveButton);
		buttonPanel.add(revertButton);
		add(buttonPanel, BorderLayout.SOUTH);

		refreshBaseline();
		revertSettings();
	}

	private void addSettingElement(JPanel contentPanel, Item item) {
		Component editor;
		switch (item.getType()) {
			case STRING, ARRAY -> editor = new PlaceholderTextField();
			case BOOLEAN -> editor = new JCheckBox();
			case INTEGER -> editor = new JSpinner(new SpinnerNumberModel(item.getRange().minimum(),
					item.getRange().minimum(), item.getRange().maximum(), 1));
			default -> throw new IllegalStateException("Unsupported setting type: " + item.getType());
		}
		editors.put(item, editor);

		GridBagConstraints constraints = new GridBagConstraints();
		constraints.insets = new Insets(5, 5, 5, 5);
		constraints.anchor = GridBagConstraints.WEST;
		constraints.gridy = editors.size() - 1;
		constraints.gridx = 0;
		constraints.fill = GridBagConstraints.NONE;
		contentPanel.add(new JLabel(item.getDescription() + ": "), constraints);
		constraints.gridx = 1;
		constraints.fill = GridBagConstraints.HORIZONTAL;
		constraints.weightx = 1.0;
		contentPanel.add(editor, constraints);
	}

	/** Persists the current control values and makes them the Revert baseline. */
	public void saveSettings() {
		EnumMap<Item, String> pending = new EnumMap<>(Item.class);
		for (Map.Entry<Item, Component> entry : editors.entrySet()) {
			pending.put(entry.getKey(), readCurrentValue(entry.getKey(), entry.getValue()));
		}
		for (Map.Entry<Item, String> entry : pending.entrySet()) {
			Setting.setValue(entry.getKey(), entry.getValue());
		}
		baseline = pending;
	}

	/** Restores every control to the last saved value without persisting. */
	public void revertSettings() {
		for (Map.Entry<Item, Component> entry : editors.entrySet()) {
			applyValue(entry.getKey(), entry.getValue(), baseline.get(entry.getKey()));
		}
	}

	Component editorFor(Item item) {
		return editors.get(item);
	}

	String baselineValue(Item item) {
		return baseline.get(item);
	}

	private void refreshBaseline() {
		EnumMap<Item, String> loaded = new EnumMap<>(Item.class);
		for (Item item : editors.keySet()) {
			switch (item.getType()) {
				case STRING, ARRAY -> loaded.put(item, Setting.getValueAsString(item));
				case BOOLEAN -> loaded.put(item, String.valueOf(Setting.getValueAsBoolean(item)));
				case INTEGER -> loaded.put(item, String.valueOf(Setting.getValueAsInteger(item)));
				default -> throw new IllegalStateException("Unsupported setting type: " + item.getType());
			}
		}
		baseline = loaded;
	}

	private static String readCurrentValue(Item item, Component editor) {
		switch (item.getType()) {
			case STRING, ARRAY -> {
				return ((PlaceholderTextField) editor).getText();
			}
			case BOOLEAN -> {
				return String.valueOf(((JCheckBox) editor).isSelected());
			}
			case INTEGER -> {
				return String.valueOf(((JSpinner) editor).getValue());
			}
			default -> throw new IllegalStateException("Unsupported setting type: " + item.getType());
		}
	}

	private static void applyValue(Item item, Component editor, String value) {
		switch (item.getType()) {
			case STRING, ARRAY -> ((PlaceholderTextField) editor).setText(value == null ? "" : value);
			case BOOLEAN -> ((JCheckBox) editor).setSelected(Boolean.parseBoolean(value));
			case INTEGER -> {
				SpinnerNumberModel model = (SpinnerNumberModel) ((JSpinner) editor).getModel();
				model.setValue(Integer.valueOf(Integer.parseInt(value)));
			}
			default -> throw new IllegalStateException("Unsupported setting type: " + item.getType());
		}
	}
}
