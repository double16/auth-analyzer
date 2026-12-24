package com.protect7.authanalyzer.gui.main;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;

import java.awt.GridBagLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import javax.swing.JTabbedPane;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import com.protect7.authanalyzer.gui.util.PlaceholderTextField;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.Setting;
import com.protect7.authanalyzer.util.Setting.Item;

public class SettingsPanelTest extends AbstractTest {

	private StubMontoyaApi api;
	private SettingsPanel panel;

	@Before
	public void setUp() {
		api = new StubMontoyaApi();
		AuthAnalyzerExtension.api = api;
		panel = new SettingsPanel();
	}

	private PlaceholderTextField textEditor(Item item) {
		return (PlaceholderTextField) panel.editorFor(item);
	}

	private JCheckBox checkBoxEditor(Item item) {
		return (JCheckBox) panel.editorFor(item);
	}

	private JSpinner spinnerEditor(Item item) {
		return (JSpinner) panel.editorFor(item);
	}

	private JButton buttonNamed(String name) {
		for (Component component : collectComponents(panel)) {
			if (component instanceof JButton && name.equals(((JButton) component).getText())) {
				return (JButton) component;
			}
		}
		return null;
	}

	private static List<Component> collectComponents(Component root) {
		List<Component> components = new ArrayList<>();
		components.add(root);
		if (root instanceof javax.swing.JComponent) {
			for (Component child : ((javax.swing.JComponent) root).getComponents()) {
				components.addAll(collectComponents(child));
			}
		}
		return components;
	}

	@Test
	public void populatesControlsFromDefaults() {
		assertEquals("token,code,user,mail,pass,key,csrf,xsrf",
				textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).getText());
		assertEquals(5, spinnerEditor(Item.NUMBER_OF_THREADS).getValue());
		assertTrue(checkBoxEditor(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT).isSelected());
		assertFalse(checkBoxEditor(Item.APPLY_FILTER_ON_MANUAL_REPEAT).isSelected());
		assertFalse(checkBoxEditor(Item.PROACTIVE_JWT_REFRESH).isSelected());
	}

	@Test
	public void populatesControlsFromPersistedValues() {
		api.preferencesMap.put(Item.NUMBER_OF_THREADS.toString(), "9");
		api.preferencesMap.put(Item.STATUS_SIMILAR_RESPONSE_LENGTH.toString(), "42");
		api.preferencesMap.put(Item.AUTOSET_PARAM_DYNAMIC_PATTERNS.toString(), "viewstate,custom");
		api.preferencesMap.put(Item.APPLY_FILTER_ON_MANUAL_REPEAT.toString(), "true");

		SettingsPanel persistedPanel = new SettingsPanel();
		assertEquals(9, ((JSpinner) persistedPanel.editorFor(Item.NUMBER_OF_THREADS)).getValue());
		assertEquals(42, ((JSpinner) persistedPanel.editorFor(Item.STATUS_SIMILAR_RESPONSE_LENGTH)).getValue());
		assertEquals("viewstate,custom",
				((PlaceholderTextField) persistedPanel.editorFor(Item.AUTOSET_PARAM_DYNAMIC_PATTERNS)).getText());
		assertTrue(((JCheckBox) persistedPanel.editorFor(Item.APPLY_FILTER_ON_MANUAL_REPEAT)).isSelected());
	}

	@Test
	public void excludedSessionsTabItemsHaveNoEditor() {
		assertNull(panel.editorFor(Item.USERNAME_CLAIM));
		assertNull(panel.editorFor(Item.JYTHON_AUTH_FLOW_FILE));
		assertNull(panel.editorFor(Item.SESSION_KEEPER_TOOLS));
	}

	@Test
	public void spinnerBoundsMatchItemRange() {
		SpinnerNumberModel model = (SpinnerNumberModel) spinnerEditor(Item.NUMBER_OF_THREADS).getModel();
		assertEquals(1, ((Number) model.getMinimum()).intValue());
		assertEquals(50, ((Number) model.getMaximum()).intValue());
		assertEquals(1, ((Number) model.getStepSize()).intValue());
	}

	@Test
	public void editingControlsDoesNotPersist() {
		textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).setText("edited");
		checkBoxEditor(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT).setSelected(false);
		spinnerEditor(Item.NUMBER_OF_THREADS).setValue(12);

		assertFalse(api.preferencesMap.containsKey(Item.AUTOSET_PARAM_STATIC_PATTERNS.toString()));
		assertFalse(api.preferencesMap.containsKey(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString()));
		assertFalse(api.preferencesMap.containsKey(Item.NUMBER_OF_THREADS.toString()));
	}

	@Test
	public void savePersistsAllEditedControlTypes() {
		textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).setText("token,edited");
		checkBoxEditor(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT).setSelected(false);
		spinnerEditor(Item.NUMBER_OF_THREADS).setValue(12);

		JButton saveButton = buttonNamed("Save");
		assertNotNull(saveButton);
		saveButton.doClick();

		assertEquals("token,edited", api.preferencesMap.get(Item.AUTOSET_PARAM_STATIC_PATTERNS.toString()));
		assertEquals("false", api.preferencesMap.get(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT.toString()));
		assertEquals("12", api.preferencesMap.get(Item.NUMBER_OF_THREADS.toString()));
	}

	@Test
	public void proactiveJwtRefreshSavesAndReverts() {
		checkBoxEditor(Item.PROACTIVE_JWT_REFRESH).setSelected(true);
		panel.saveSettings();
		assertEquals("true", api.preferencesMap.get(Item.PROACTIVE_JWT_REFRESH.toString()));

		checkBoxEditor(Item.PROACTIVE_JWT_REFRESH).setSelected(false);
		panel.revertSettings();
		assertTrue(checkBoxEditor(Item.PROACTIVE_JWT_REFRESH).isSelected());
		assertEquals("true", api.preferencesMap.get(Item.PROACTIVE_JWT_REFRESH.toString()));
	}

	@Test
	public void revertDiscardsEditsWithoutPersisting() {
		api.preferencesMap.put(Item.NUMBER_OF_THREADS.toString(), "7");
		SettingsPanel loadedPanel = new SettingsPanel();
		((JSpinner) loadedPanel.editorFor(Item.NUMBER_OF_THREADS)).setValue(20);
		((PlaceholderTextField) loadedPanel.editorFor(Item.AUTOSET_PARAM_STATIC_PATTERNS)).setText("edited");
		((JCheckBox) loadedPanel.editorFor(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)).setSelected(false);

		loadedPanel.revertSettings();

		assertEquals(7, ((JSpinner) loadedPanel.editorFor(Item.NUMBER_OF_THREADS)).getValue());
		assertEquals("token,code,user,mail,pass,key,csrf,xsrf",
				((PlaceholderTextField) loadedPanel.editorFor(Item.AUTOSET_PARAM_STATIC_PATTERNS)).getText());
		assertTrue(((JCheckBox) loadedPanel.editorFor(Item.ONLY_ONE_THREAD_IF_PROMT_FOR_INPUT)).isSelected());
		assertEquals("7", api.preferencesMap.get(Item.NUMBER_OF_THREADS.toString()));
		assertFalse(api.preferencesMap.containsKey(Item.AUTOSET_PARAM_STATIC_PATTERNS.toString()));
	}

	@Test
	public void revertAfterSaveRestoresSavedBaseline() {
		spinnerEditor(Item.NUMBER_OF_THREADS).setValue(11);
		textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).setText("saved");
		panel.saveSettings();

		spinnerEditor(Item.NUMBER_OF_THREADS).setValue(33);
		textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).setText("unsaved");
		panel.revertSettings();

		assertEquals(11, spinnerEditor(Item.NUMBER_OF_THREADS).getValue());
		assertEquals("saved", textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).getText());
		assertEquals("11", api.preferencesMap.get(Item.NUMBER_OF_THREADS.toString()));
	}

	@Test
	public void revertButtonRestoresBaseline() {
		spinnerEditor(Item.DELAY_BETWEEN_REQUESTS).setValue(500);
		JButton revertButton = buttonNamed("Revert");
		assertNotNull(revertButton);
		revertButton.doClick();
		assertEquals(0, spinnerEditor(Item.DELAY_BETWEEN_REQUESTS).getValue());
		assertFalse(api.preferencesMap.containsKey(Item.DELAY_BETWEEN_REQUESTS.toString()));
	}

	@Test
	public void mainPanelHasSessionsAnalyzerSettingsTabsInOrder() {
		MainPanel mainPanel = new MainPanel();
		try {
			assertTrue(mainPanel.getComponent(0) instanceof JTabbedPane);
			JTabbedPane outerPane = (JTabbedPane) mainPanel.getComponent(0);
			assertEquals(3, outerPane.getTabCount());
			assertEquals("Sessions", outerPane.getTitleAt(0));
			assertEquals("Analyzer", outerPane.getTitleAt(1));
			assertEquals("Settings", outerPane.getTitleAt(2));
			assertEquals(1, outerPane.getSelectedIndex());
			assertSame(mainPanel.getSettingsPanel(), outerPane.getComponentAt(2));
		} finally {
			mainPanel.dispose();
		}
	}

	@Test
	public void rowsKeepNaturalHeightWhenPanelIsTall() {
		assertTrue(panel.getComponent(0) instanceof JScrollPane);
		Container contentPanel = (Container) ((JScrollPane) panel.getComponent(0)).getViewport().getView();
		assertTrue("Rows must not use GridLayout, which stretches them to fill the viewport",
				contentPanel.getLayout() instanceof GridBagLayout);

		int preferredEditorHeight = spinnerEditor(Item.NUMBER_OF_THREADS).getPreferredSize().height;
		panel.setSize(1200, 1200);
		panel.doLayout();
		// Editors must stay near their preferred height, not stretch with the panel.
		assertTrue(spinnerEditor(Item.NUMBER_OF_THREADS).getHeight() <= preferredEditorHeight + 4);
		assertTrue(textEditor(Item.AUTOSET_PARAM_STATIC_PATTERNS).getHeight() <= preferredEditorHeight + 4);
	}
}
