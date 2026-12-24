package com.protect7.authanalyzer.gui.util;

import java.util.Collections;
import javax.swing.JCheckBox;
import javax.swing.RowFilter;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.table.TableRowSorter;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.gui.main.CenterPanel;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;

public class CustomRowSorter extends TableRowSorter<RequestTableModel> {

	public CustomRowSorter(CenterPanel centerPanel, RequestTableModel tableModel, JCheckBox showOnlyMarked,
			JCheckBox showDuplicates, JCheckBox showBypassed, JCheckBox showPotentialBypassed,
			JCheckBox showNotBypassed, JCheckBox showNA, PlaceholderTextField filterText, JCheckBox searchInPath,
			JCheckBox searchInRequest, JCheckBox searchInResponse, JCheckBox negativeSearch) {
		super(tableModel);
		showOnlyMarked.addActionListener(e -> tableModel.refresh());
		showDuplicates.addActionListener(e -> tableModel.refresh());
		showBypassed.addActionListener(e -> tableModel.refresh());
		showPotentialBypassed.addActionListener(e -> tableModel.refresh());
		showNotBypassed.addActionListener(e -> tableModel.refresh());
		showNA.addActionListener(e -> tableModel.refresh());
		filterText.addActionListener(e -> tableModel.refresh());
		setMaxSortKeys(1);
		setSortKeys(Collections.singletonList(new RowSorter.SortKey(0, SortOrder.DESCENDING)));

		RowFilter<Object, Object> filter = new RowFilter<>() {

			public boolean include(Entry<?, ?> entry) {
				if (filterText.getText() != null && !filterText.getText().isEmpty()) {
					centerPanel.toggleSearchButtonText();
					boolean doShow = false;
					if (searchInPath.isSelected()) {
						boolean contained = entry.getStringValue(3).toString().contains(filterText.getText());
						if ((contained && !negativeSearch.isSelected())
								|| (!contained && negativeSearch.isSelected())) {
							doShow = true;
						}
					}
					if (searchInRequest.isSelected() && !doShow) {
						int id = Integer.parseInt(entry.getStringValue(0));
						for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
							AnalyzerRequestResponse analyzerRequestResponse = session.getRequestResponseMap().get(id);
							// Sessions without a replayed message (paused, disabled,
							// filtered, ...) must not abort the search for other sessions.
							if (analyzerRequestResponse == null || analyzerRequestResponse.requestResponse() == null
									|| analyzerRequestResponse.requestResponse().request() == null) {
								continue;
							}
							try {
								String response = new String(
										analyzerRequestResponse.requestResponse().request().toByteArray().getBytes());
								boolean contained = response.contains(filterText.getText());
								if ((contained && !negativeSearch.isSelected())
										|| (!contained && negativeSearch.isSelected())) {
									doShow = true;
									break;
								}
							} catch (Exception e) {
								// A single unreadable message must not hide other matches.
							}
						}
					}
					if (searchInResponse.isSelected() && !doShow) {
						int id = Integer.parseInt(entry.getStringValue(0));
						for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
							AnalyzerRequestResponse analyzerRequestResponse = session.getRequestResponseMap().get(id);
							if (analyzerRequestResponse == null || analyzerRequestResponse.requestResponse() == null
									|| analyzerRequestResponse.requestResponse().response() == null) {
								continue;
							}
							try {
								String response = new String(
										analyzerRequestResponse.requestResponse().response().toByteArray().getBytes());
								boolean contained = response.contains(filterText.getText());
								if ((contained && !negativeSearch.isSelected())
										|| (!contained && negativeSearch.isSelected())) {
									doShow = true;
									break;
								}
							} catch (Exception e) {
								// A single unreadable message must not hide other matches.
							}
						}
					}
					centerPanel.toggleSearchButtonText();
					if (!doShow && (searchInPath.isSelected() || searchInResponse.isSelected()
							|| searchInRequest.isSelected())) {
						return false;
					}
				}
				if (showOnlyMarked.isSelected()) {
					OriginalRequestResponse requestResponse = tableModel
							.getOriginalRequestResponseById(Integer.parseInt(entry.getStringValue(0)));
					if (requestResponse != null && !requestResponse.isMarked()) {
						return false;
					}
				}
				if (!showDuplicates.isSelected()) {
					String endpoint = entry.getStringValue(1).toString() + entry.getStringValue(2).toString()
							+ entry.getStringValue(3).toString();
					if (tableModel.isDuplicate(Integer.parseInt(entry.getStringValue(0)), endpoint)) {
						return false;
					}
				}
				int id = Integer.parseInt(entry.getStringValue(0));
				if (showBypassed.isSelected() && statusFor(id, BypassConstants.SAME)) {
					return true;
				}
				if (showPotentialBypassed.isSelected() && statusFor(id, BypassConstants.SIMILAR)) {
					return true;
				}
				if (showNotBypassed.isSelected() && statusFor(id, BypassConstants.DIFFERENT)) {
					return true;
				}
				if (showNA.isSelected() && statusFor(id, BypassConstants.NA)) {
					return true;
				}
				return false;
			}
		};

		setRowFilter(filter);
	}

	private boolean statusFor(int id, BypassConstants status) {
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			AnalyzerRequestResponse response = session.getRequestResponseMap().get(id);
			if (response != null && response.status() == status) {
				return true;
			}
		}
		return false;
	}
}
