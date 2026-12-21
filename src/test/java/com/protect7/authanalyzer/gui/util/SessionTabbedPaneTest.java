package com.protect7.authanalyzer.gui.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.awt.Component;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import org.junit.Before;
import org.junit.Test;

public class SessionTabbedPaneTest {

	private SessionTabbedPane pane;
	private final List<String> renamed = new ArrayList<>();
	private final List<String> deleted = new ArrayList<>();
	private int newSessions;
	private int clones;

	@Before
	public void setUp() {
		pane = new SessionTabbedPane();
		pane.addRenameSessionListener(renamed::add);
		pane.addDeleteSessionListener(deleted::add);
		pane.addNewSessionListener(() -> newSessions++);
		pane.addCloneSessionListener(() -> clones++);
		pane.setSize(600, 200);
		pane.doLayout();
	}

	@Test
	public void pressingPanelPaddingOutsideLabelSelectsCustomTab() {
		pane.addTab("alice", new JPanel());
		pane.addTab("bob", new JPanel());
		pane.doLayout();
		Component tab = pane.getTabComponentAt(0);
		pane.setSelectedIndex(1);

		press(tab, 1, 1, 1);

		assertEquals(0, pane.getSelectedIndex());
	}

	@Test
	public void pressingLabelSelectsCustomTab() {
		pane.addTab("alice", new JPanel());
		pane.addTab("bob", new JPanel());
		pane.doLayout();
		JLabel label = findLabel(pane.getTabComponentAt(0), "alice ");
		pane.setSelectedIndex(1);

		press(label, 2, 2, 1);

		assertEquals(0, pane.getSelectedIndex());
	}

	@Test
	public void doubleClickOnPanelOrLabelRenamesExactlyOnceAndSelects() {
		pane.addTab("alice", new JPanel());
		pane.addTab("bob", new JPanel());
		pane.doLayout();
		Component tab = pane.getTabComponentAt(0);
		pane.setSelectedIndex(1);

		click(tab, 1, 1, 1);
		click(tab, 1, 1, 2);

		assertEquals(0, pane.getSelectedIndex());
		assertEquals(List.of("alice"), renamed);
	}

	@Test
	public void pressingDeleteButtonDoesNotSelectOrRename() {
		pane.addTab("alice", new JPanel());
		pane.addTab("bob", new JPanel());
		pane.doLayout();
		JButton deleteButton = findButton(pane.getTabComponentAt(0), "X");
		pane.setSelectedIndex(1);

		click(deleteButton, 2, 2, 1);
		click(deleteButton, 2, 2, 2);

		assertEquals(1, pane.getSelectedIndex());
		assertTrue(renamed.isEmpty());
		assertTrue(deleted.isEmpty());
	}

	@Test
	public void deleteButtonActionStillDeletes() {
		pane.addTab("alice", new JPanel());
		JButton deleteButton = findButton(pane.getTabComponentAt(0), "X");

		deleteButton.doClick();

		assertEquals(List.of("alice"), deleted);
	}

	@Test
	public void pressingAutoTabLabelBadgeOrPaddingSelectsAutoTab() {
		pane.addTab("alice", new JPanel());
		pane.addAutoTab("bob", new JPanel());
		pane.doLayout();
		Component tab = pane.getTabComponentAt(0);
		pane.setSelectedIndex(1);

		press(findLabel(tab, "bob"), 2, 2, 1);
		assertEquals(0, pane.getSelectedIndex());

		pane.setSelectedIndex(1);
		press(findLabel(tab, "AUTO"), 2, 2, 1);
		assertEquals(0, pane.getSelectedIndex());

		pane.setSelectedIndex(1);
		press(tab, 1, 1, 1);
		assertEquals(0, pane.getSelectedIndex());
	}

	@Test
	public void addSessionTabHasListenerOnPanelAndLabelAndMenuItemsInvokeListeners() {
		Component tab = pane.getTabComponentAt(pane.getTabCount() - 1);
		assertTrue(tab instanceof SessionTabbedPane.AddSessionTab);
		assertTrue(tab.getMouseListeners().length > 0);
		assertTrue(findLabel(tab, "...").getMouseListeners().length > 0);

		JPopupMenu menu = ((SessionTabbedPane.AddSessionTab) tab).createContextMenu();
		assertEquals(2, menu.getComponentCount());
		((javax.swing.JMenuItem) menu.getComponent(0)).doClick();
		((javax.swing.JMenuItem) menu.getComponent(1)).doClick();

		assertEquals(1, newSessions);
		assertEquals(1, clones);
	}

	@Test
	public void menuItemsWithNoListenersDoNothing() {
		SessionTabbedPane bare = new SessionTabbedPane();
		Component tab = bare.getTabComponentAt(bare.getTabCount() - 1);
		JPopupMenu menu = ((SessionTabbedPane.AddSessionTab) tab).createContextMenu();
		((javax.swing.JMenuItem) menu.getComponent(0)).doClick();
		((javax.swing.JMenuItem) menu.getComponent(1)).doClick();
		assertTrue(true);
	}

	@Test
	public void autoTabRegistryHelpersTrackAndRemoveAutoTabs() {
		pane.addAutoTab("alice", new JPanel());
		pane.addAutoTab("bob", new JPanel());
		assertEquals(2, pane.getAutoTabCount());
		assertTrue(pane.isAutoTabTitle("alice"));
		assertFalse(pane.isAutoTabTitle("carol"));
		assertEquals(2, pane.getAutoTabTitles().size());
		assertTrue(pane.getAutoTabTitles().containsAll(List.of("alice", "bob")));

		assertTrue(pane.removeAutoTab("alice"));
		assertFalse(pane.removeAutoTab("alice"));
		assertEquals(1, pane.getAutoTabCount());

		pane.removeAllAutoTabs();
		assertEquals(0, pane.getAutoTabCount());
		assertEquals(1, pane.getTabCount());
	}

	private void press(Component target, int x, int y, int clickCount) {
		target.dispatchEvent(new MouseEvent(target, MouseEvent.MOUSE_PRESSED, System.currentTimeMillis(), 0, x, y,
				clickCount, false));
	}

	private void click(Component target, int x, int y, int clickCount) {
		press(target, x, y, clickCount);
		target.dispatchEvent(new MouseEvent(target, MouseEvent.MOUSE_CLICKED, System.currentTimeMillis(), 0, x, y,
				clickCount, false));
	}

	private JLabel findLabel(Component root, String text) {
		if (root instanceof JLabel && text.equals(((JLabel) root).getText())) {
			return (JLabel) root;
		}
		if (root instanceof java.awt.Container) {
			for (Component child : ((java.awt.Container) root).getComponents()) {
				JLabel found = findLabel(child, text);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	private JButton findButton(Component root, String text) {
		if (root instanceof JButton && text.equals(((JButton) root).getText())) {
			return (JButton) root;
		}
		if (root instanceof java.awt.Container) {
			for (Component child : ((java.awt.Container) root).getComponents()) {
				JButton found = findButton(child, text);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}
}
