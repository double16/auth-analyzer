package com.protect7.authanalyzer.gui.util;

import java.awt.Component;

import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;

import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.ThemeHelper;

public class BypassCellRenderer extends DefaultTableCellRenderer {

	private static final long serialVersionUID = 1L;

	@Override
	public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus,
			int row, int column) {
		Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
		String statusPrefix = statusPrefix(value);
		if (statusPrefix != null) {
			if (!isSelected) {
				if (BypassConstants.SAME.toString().equals(statusPrefix)) {
					c.setBackground(ThemeHelper.getStatusTint(255, 51, 51));
				} else if (BypassConstants.SIMILAR.toString().equals(statusPrefix)) {
					c.setBackground(ThemeHelper.getStatusTint(255, 153, 0));
				} else if (BypassConstants.DIFFERENT.toString().equals(statusPrefix)) {
					c.setBackground(ThemeHelper.getStatusTint(0, 255, 51));
				}
			}
		} else {
			RequestTableModel tableModel = (RequestTableModel) table.getModel();
			final OriginalRequestResponse requestResponse = tableModel
					.getOriginalRequestResponse(table.convertRowIndexToModel(row));
			if (requestResponse != null && requestResponse.isMarked()) {
				if (!isSelected) {
					c.setBackground(ThemeHelper.getMarkedTint());
				} else {
					c.setBackground(ThemeHelper.getMarkedSelectedTint());
				}
			} else {
				if (!isSelected) {
					if (row % 2 == 0) {
						c.setBackground(table.getBackground());
					} else {
						c.setBackground(ThemeHelper.getBandingColor());
					}
				}
			}
		}
		return c;
	}

	private String statusPrefix(Object value) {
		if (value instanceof String s) {
			int index = s.indexOf(" (");
			String prefix = index == -1 ? s : s.substring(0, index);
			if (BypassConstants.SAME.toString().equals(prefix) || BypassConstants.SIMILAR.toString().equals(prefix)
					|| BypassConstants.DIFFERENT.toString().equals(prefix)) {
				return prefix;
			}
		}
		return null;
	}
}
