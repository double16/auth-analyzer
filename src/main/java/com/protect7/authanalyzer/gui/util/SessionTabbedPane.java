package com.protect7.authanalyzer.gui.util;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JTabbedPane;
import com.protect7.authanalyzer.gui.listener.CloneSessionListener;
import com.protect7.authanalyzer.gui.listener.DeleteSessionListener;
import com.protect7.authanalyzer.gui.listener.NewSessionListener;
import com.protect7.authanalyzer.gui.listener.RenameSessionListener;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class SessionTabbedPane extends JTabbedPane {

	private static final long serialVersionUID = -2210225276859158505L;
	private DeleteSessionListener deleteSessionListener = null;
	private RenameSessionListener renameSessionListener = null;
	private NewSessionListener newSessionListener = null;
	private CloneSessionListener cloneSessionListener = null;
	private boolean modifEnabled = true;
	private final Set<String> autoTabTitles = new HashSet<>();

	public SessionTabbedPane() {
		super();
		addTabNewSession();
	}

	public void addDeleteSessionListener(DeleteSessionListener deleteSessionListener) {
		this.deleteSessionListener = deleteSessionListener;
	}

	public void addRenameSessionListener(RenameSessionListener renameSessionListener) {
		this.renameSessionListener = renameSessionListener;
	}

	public void addNewSessionListener(NewSessionListener newSessionListener) {
		this.newSessionListener = newSessionListener;
	}

	public void addCloneSessionListener(CloneSessionListener cloneSessionListener) {
		this.cloneSessionListener = cloneSessionListener;
	}

	public void setModifEnabled(boolean modifEnabled) {
		this.modifEnabled = modifEnabled;
	}

	public boolean isAutoTabTitle(String title) {
		return title != null && autoTabTitles.contains(title);
	}

	public List<String> getAutoTabTitles() {
		return new ArrayList<>(autoTabTitles);
	}

	/** Number of auto tabs currently present. */
	public int getAutoTabCount() {
		int count = 0;
		for (int i = 0; i < getTabCount(); i++) {
			if (isAutoTab(i)) {
				count++;
			}
		}
		return count;
	}

	private boolean isAutoTab(int index) {
		return isAutoTabTitle(getTitleAt(index));
	}

	@Override
	public void setTitleAt(int index, String title) {
		if (isAutoTab(index)) {
			return;
		}
		super.setTitleAt(index, title);
		setTabComponentAt(index, new SessionTab(title));
	}

	@Override
	public void addTab(String title, Component component) {
		int index = getTabCount() - 1;
		insertTab(title, null, component, null, index);
		setTabComponentAt(index, new SessionTab(title));
	}

	/**
	 * Adds a tab for an auto-managed session at the top of the custom-tab group
	 * (right after existing auto tabs). Replaces any existing auto tab with the
	 * same title.
	 */
	public void addAutoTab(String title, Component component) {
		removeAutoTab(title);
		int insertIndex = getAutoTabCount();
		insertTab(title, null, component, null, insertIndex);
		setTabComponentAt(insertIndex, new AutoSessionTab(title));
		autoTabTitles.add(title);
	}

	/**
	 * Removes the auto tab with the given title. Returns true if one was removed.
	 */
	public boolean removeAutoTab(String title) {
		for (int i = 0; i < getTabCount(); i++) {
			String tabTitle = getTitleAt(i);
			if (tabTitle != null && tabTitle.equals(title) && isAutoTabTitle(tabTitle)) {
				remove(i);
				autoTabTitles.remove(title);
				return true;
			}
		}
		return false;
	}

	/**
	 * Removes all auto tabs, keeping custom tabs and the trailing add-session tab.
	 */
	public void removeAllAutoTabs() {
		for (int i = getTabCount() - 1; i >= 0; i--) {
			if (isAutoTab(i)) {
				remove(i);
			}
		}
		autoTabTitles.clear();
	}

	/**
	 * Removes all custom tabs, keeping auto tabs and the trailing add-session tab.
	 */
	@Override
	public void removeAll() {
		for (int i = getTabCount() - 1; i >= 0; i--) {
			Component tabComponent = getTabComponentAt(i);
			if (isAutoTab(i) || tabComponent instanceof AddSessionTab) {
				continue;
			}
			remove(i);
		}
	}

	public void addTabNewSession() {
		String text = "...";
		int location = getTabCount();
		insertTab(text, null, null, null, location);
		setTabComponentAt(location, new AddSessionTab(null, text));
		setEnabledAt(location, false);
	}

	/**
	 * Resolves the current tab index of the given tab component. Auto tabs can be
	 * inserted/removed when sessions are discovered, so the index must not be
	 * captured at creation time.
	 */
	private int currentTabIndex(Component component) {
		for (int i = 0; i < getTabCount(); i++) {
			if (getTabComponentAt(i) == component) {
				return i;
			}
		}
		return -1;
	}

	public class SessionTab extends JPanel {

		private static final long serialVersionUID = 3898047768157638854L;

		public SessionTab(String title) {
			FlowLayout flowLayout = new FlowLayout(FlowLayout.CENTER, 3, 3);
			setLayout(flowLayout);
			JLabel titleLabel = new JLabel(title + " ");
			add(titleLabel);
			titleLabel.setToolTipText("Rename Session");
			// Mouse events do not bubble from children to the parent panel, so
			// the same handler is registered on the panel and on every child;
			// exactly one of them fires for a given click (the deepest one).
			// Clicks on the delete button are excluded via the source check.
			MouseAdapter mouseAdapter = new MouseAdapter() {
				@Override
				public void mousePressed(MouseEvent e) {
					if (e.getSource() instanceof JButton) {
						return;
					}
					int currentIndex = currentTabIndex(SessionTab.this);
					if (currentIndex >= 0) {
						setSelectedIndex(currentIndex);
					}
				}

				@Override
				public void mouseClicked(MouseEvent e) {
					if (e.getSource() instanceof JButton) {
						return;
					}
					int currentIndex = currentTabIndex(SessionTab.this);
					if (currentIndex >= 0) {
						setSelectedIndex(currentIndex);
					}
					if (e.getClickCount() == 2 && canModify()) {
						if (renameSessionListener != null) {
							renameSessionListener.renameSession(title);
						}
					}
				}
			};
			addMouseListener(mouseAdapter);
			titleLabel.addMouseListener(mouseAdapter);
			JButton deleteButton = new JButton("X");
			deleteButton.setMargin(new Insets(0, 0, 0, 0));
			deleteButton.setToolTipText("Delete Session");
			deleteButton.addActionListener(e -> {
				if (canModify() && deleteSessionListener != null) {
					deleteSessionListener.deleteSession(title);
				}
			});
			deleteButton.addMouseListener(mouseAdapter);
			add(deleteButton);
		}
	}

	public class AutoSessionTab extends JPanel {

		private static final long serialVersionUID = 8178047768157638854L;

		public AutoSessionTab(String title) {
			FlowLayout flowLayout = new FlowLayout(FlowLayout.CENTER, 3, 3);
			setLayout(flowLayout);
			setOpaque(false);
			JLabel titleLabel = new JLabel(title);
			titleLabel.setToolTipText("Auto-generated session (synced from the registry)");
			// Registered on the panel and every child (see SessionTab): mouse
			// events do not bubble, so this makes the whole tab clickable,
			// including the AUTO badge.
			MouseAdapter mouseAdapter = new MouseAdapter() {
				@Override
				public void mousePressed(MouseEvent e) {
					int currentIndex = currentTabIndex(AutoSessionTab.this);
					if (currentIndex >= 0) {
						setSelectedIndex(currentIndex);
					}
				}
			};
			addMouseListener(mouseAdapter);
			titleLabel.addMouseListener(mouseAdapter);
			add(titleLabel);
			javax.swing.JLabel badge = new javax.swing.JLabel("AUTO");
			badge.setToolTipText("Auto-generated — managed in the Sessions tab");
			badge.setFont(badge.getFont().deriveFont(10f));
			badge.setForeground(new java.awt.Color(120, 120, 120));
			badge.addMouseListener(mouseAdapter);
			add(badge);
		}
	}

	public class AddSessionTab extends JPanel {

		private static final long serialVersionUID = 9025776536297919810L;

		public AddSessionTab(final Component tab, String title) {

			setOpaque(false);
			FlowLayout flowLayout = new FlowLayout(FlowLayout.CENTER, 3, 3);
			setLayout(flowLayout);
			JLabel titleLabel = new JLabel(title);
			add(titleLabel);
			// Registered on the panel and the label (see SessionTab): mouse
			// events do not bubble, so the whole tab opens the menu.
			MouseAdapter mouseAdapter = new MouseAdapter() {
				@Override
				public void mouseReleased(MouseEvent event) {
					showContextMenu(event);
				}
			};
			addMouseListener(mouseAdapter);
			titleLabel.addMouseListener(mouseAdapter);
		}

		void showContextMenu(MouseEvent event) {
			createContextMenu().show(event.getComponent(), event.getX(), event.getY());
		}

		JPopupMenu createContextMenu() {
			JPopupMenu contextMenu = new JPopupMenu();
			JMenuItem newSessionItem = new JMenuItem("Add New Session");
			newSessionItem.addActionListener(e -> {
				if (canModify() && newSessionListener != null) {
					newSessionListener.newSession();
				}
			});
			contextMenu.add(newSessionItem);
			JMenuItem cloneSessionItem = new JMenuItem("Clone Selected Session");
			cloneSessionItem.addActionListener(e -> {
				if (canModify() && cloneSessionListener != null) {
					cloneSessionListener.cloneSession();
				}
			});
			contextMenu.add(cloneSessionItem);
			return contextMenu;
		}
	}

	public boolean canModify() {
		if (!modifEnabled) {
			JOptionPane.showMessageDialog(this, "Auth Analyzer running...\nCurrently no modifications possible!\n",
					"Modification not possible", JOptionPane.WARNING_MESSAGE);
			return false;
		}
		return true;
	}
}
