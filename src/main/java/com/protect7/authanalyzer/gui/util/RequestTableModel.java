package com.protect7.authanalyzer.gui.util;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;

public class RequestTableModel extends AbstractTableModel {

	private static final long serialVersionUID = 1L;
	private final CopyOnWriteArrayList<OriginalRequestResponse> originalRequestResponseList = new CopyOnWriteArrayList<>();
	private final CurrentConfig config = CurrentConfig.getCurrentConfig();
	private static final int FIRST_SESSION_COLUMN = 5;
	private static final int STATIC_COLUMN_COUNT = 6;

	public List<OriginalRequestResponse> getOriginalRequestResponseList() {
		return originalRequestResponseList;
	}

	public synchronized void addNewRequestResponse(OriginalRequestResponse requestResponse) {
		originalRequestResponseList.add(requestResponse);
		final int index = originalRequestResponseList.size() - 1;
		SwingUtilities.invokeLater(() -> fireTableRowsInserted(index, index));
	}

	public boolean isDuplicate(int id, String endpoint) {
		for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
			if (requestResponse.getEndpoint().equals(endpoint) && requestResponse.getId() < id) {
				return true;
			}
		}
		return false;
	}

	public void deleteRequestResponse(OriginalRequestResponse requestResponse) {
		originalRequestResponseList.remove(requestResponse);
		SwingUtilities.invokeLater(this::fireTableDataChanged);
	}

	public void clearRequestMap() {
		originalRequestResponseList.clear();
		fireTableDataChanged();
	}

	public OriginalRequestResponse getOriginalRequestResponse(int listIndex) {
		if (listIndex < originalRequestResponseList.size()) {
			return originalRequestResponseList.get(listIndex);
		} else {
			return null;
		}
	}

	public OriginalRequestResponse getOriginalRequestResponseById(int id) {
		for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
			if (requestResponse.getId() == id) {
				return requestResponse;
			}
		}
		return null;
	}

	private int commentColumn() {
		return FIRST_SESSION_COLUMN + config.getSessions().size();
	}

	private byte[] responseBody(OriginalRequestResponse original) {
		if (original == null || original.getRequestResponse() == null
				|| original.getRequestResponse().response() == null) {
			return null;
		}
		return original.getRequestResponse().response().body().getBytes();
	}

	private byte[] responseBody(AnalyzerRequestResponse response) {
		if (response == null || response.requestResponse() == null || response.requestResponse().response() == null) {
			return null;
		}
		return response.requestResponse().response().body().getBytes();
	}

	private String signalLabel(OriginalRequestResponse original, AnalyzerRequestResponse response) {
		byte[] originalBody = responseBody(original);
		byte[] sessionBody = responseBody(response);
		if (originalBody != null && sessionBody != null && Arrays.equals(originalBody, sessionBody)) {
			return "content";
		}
		if (response.statusCode() != -1 && original.getStatusCode() == response.statusCode()) {
			return String.valueOf(response.statusCode());
		}
		int originalLength = original.getResponseContentLength();
		int sessionLength = response.responseContentLength();
		if (originalLength >= 0 && sessionLength >= 0) {
			long range = CurrentConfig.similarLengthRange(originalLength, config.getDerivationForSimilarStatus());
			if (Math.abs((long) originalLength - sessionLength) <= range) {
				return "length";
			}
		}
		return "none";
	}

	private String buildSignalCell(OriginalRequestResponse original, AnalyzerRequestResponse response) {
		if (response == null) {
			return "N/A (—)";
		}
		BypassConstants status = response.status();
		if (status == BypassConstants.NA) {
			return "N/A (—)";
		}
		return status + " (" + signalLabel(original, response) + ")";
	}

	@Override
	public int getColumnCount() {
		return STATIC_COLUMN_COUNT + config.getSessions().size();
	}

	@Override
	public int getRowCount() {
		return originalRequestResponseList.size();
	}

	@Override
	public Object getValueAt(int row, int column) {
		if (row < 0 || row >= originalRequestResponseList.size()) {
			return null;
		}
		OriginalRequestResponse originalRequestResponse = originalRequestResponseList.get(row);
		if (column == 0) {
			return originalRequestResponse.getId();
		}
		if (column == 1) {
			return originalRequestResponse.getMethod();
		}
		if (column == 2) {
			return originalRequestResponse.getHost();
		}
		if (column == 3) {
			return originalRequestResponse.getUrl();
		}
		if (column == 4) {
			return originalRequestResponse.getStatusCode();
		}
		if (column >= FIRST_SESSION_COLUMN && column < commentColumn()) {
			AnalyzerRequestResponse response = config.getSessions().get(column - FIRST_SESSION_COLUMN)
					.getRequestResponseMap().get(originalRequestResponse.getId());
			return buildSignalCell(originalRequestResponse, response);
		}
		if (column == commentColumn()) {
			return originalRequestResponse.getComment();
		}
		throw new IndexOutOfBoundsException("Column index out of bounds: " + column);
	}

	@Override
	public String getColumnName(int column) {
		if (column == 0) {
			return Column.ID.toString();
		}
		if (column == 1) {
			return Column.Method.toString();
		}
		if (column == 2) {
			return Column.Host.toString();
		}
		if (column == 3) {
			return Column.Path.toString();
		}
		if (column == 4) {
			return Column.Code.toString();
		}
		if (column >= FIRST_SESSION_COLUMN && column < commentColumn()) {
			return config.getSessions().get(column - FIRST_SESSION_COLUMN).getName();
		}
		if (column == commentColumn()) {
			return Column.Comment.toString();
		}
		throw new IndexOutOfBoundsException("Column index out of bounds: " + column);
	}

	@Override
	public Class<?> getColumnClass(int columnIndex) {
		if (columnIndex == 0) {
			return Integer.class;
		}
		if (columnIndex == 1) {
			return String.class;
		}
		if (columnIndex == 2) {
			return String.class;
		}
		if (columnIndex == 3) {
			return String.class;
		}
		if (columnIndex == 4) {
			return Integer.class;
		}
		if (columnIndex >= FIRST_SESSION_COLUMN && columnIndex < commentColumn()) {
			return String.class;
		}
		if (columnIndex == commentColumn()) {
			return String.class;
		}
		throw new IndexOutOfBoundsException("Column index out of bounds: " + columnIndex);
	}

	public enum Column {
		ID, Method, Host, Path, Code, Signal, Comment;

		public static EnumSet<Column> getDefaultSet() {
			return EnumSet.of(ID, Method, Host, Path, Signal);
		}

	}
}
