package com.protect7.authanalyzer.gui.util;

import java.awt.Color;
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
		if (value instanceof BypassConstants bypassConstant
				&& !value.toString().equals(BypassConstants.NA.toString())) {
			if (bypassConstant == BypassConstants.SAME) {
				if (!isSelected) {
					c.setBackground(ThemeHelper.getStatusTint(255, 51, 51));
				}
			}
			if (bypassConstant == BypassConstants.SIMILAR) {
				if (!isSelected) {
					c.setBackground(ThemeHelper.getStatusTint(255, 153, 0));
				}
			}
			if (bypassConstant == BypassConstants.DIFFERENT) {
				if (!isSelected) {
					c.setBackground(ThemeHelper.getStatusTint(0, 255, 51));
				}
			}
		} else {
			RequestTableModel tableModel = (RequestTableModel) table.getModel();
			final OriginalRequestResponse requestResponse = tableModel
					.getOriginalRequestResponse(table.convertRowIndexToModel(row));
			if (requestResponse.isMarked()) {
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
}
