package com.protect7.authanalyzer.util;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class DataExporter {

	private static final DataExporter mInstance = new DataExporter();

	public static DataExporter getDataExporter() {
		return mInstance;
	}

	public boolean createXML(File file, ArrayList<OriginalRequestResponse> originalRequestResponseList,
			ArrayList<Session> sessions, EnumSet<MainColumn> mainColumns, EnumSet<SessionColumn> sessionColumns,
			boolean doBase64Encode) {
		try (FileWriter writer = new FileWriter(file)) {
			writer.write("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Content>");

			// Write Body
			for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
				writer.write("<Message>");
				HttpRequestResponse originalRequestResponse = requestResponse.getRequestResponse();
				HttpRequest originalRequest = originalRequestResponse == null
						? null
						: originalRequestResponse.request();
				StringBuilder row = new StringBuilder();
				for (MainColumn column : mainColumns) {
					String cellValue = getCellValue(column, requestResponse.getId(), originalRequest,
							originalRequestResponse, requestResponse.getComment());
					row.append("<").append(column.getName().replace(" ", "_")).append(">")
							.append(setIntoCDATA(cellValue)).append("</").append(column.getName().replace(" ", "_"))
							.append(">\n");
				}
				for (SessionColumn column : sessionColumns) {
					if (column != SessionColumn.BYPASS_STATUS) {
						String data;
						String cellValue = getCellValue(column, requestResponse.getId(), originalRequestResponse, null);
						if ((column == SessionColumn.REQUEST || column == SessionColumn.RESPONSE) && doBase64Encode) {
							data = Base64.getEncoder().encodeToString(cellValue.getBytes());
						} else {
							data = setIntoCDATA(cellValue);
						}
						row.append("<Original_").append(column.getName().replace(" ", "_")).append(">").append(data)
								.append("</Original_").append(column.getName().replace(" ", "_")).append(">\n");
					}
				}
				for (Session session : sessions) {
					AnalyzerRequestResponse sessionRequestResponse = session.getRequestResponseMap()
							.get(requestResponse.getId());
					HttpRequestResponse sessionMessage = sessionRequestResponse == null
							? null
							: sessionRequestResponse.requestResponse();
					BypassConstants sessionBypassStatus = sessionRequestResponse == null
							? null
							: sessionRequestResponse.status();
					for (SessionColumn column : sessionColumns) {
						String data;
						String cellValue = getCellValue(column, requestResponse.getId(), sessionMessage,
								sessionBypassStatus);
						if ((column == SessionColumn.REQUEST || column == SessionColumn.RESPONSE) && doBase64Encode) {
							data = Base64.getEncoder().encodeToString(cellValue.getBytes());
						} else {
							data = setIntoCDATA(cellValue);
						}
						row.append("<").append(session.getName().replace(" ", "_")).append("_")
								.append(column.getName().replace(" ", "_")).append(">").append(data).append("</")
								.append(session.getName().replace(" ", "_")).append("_")
								.append(column.getName().replace(" ", "_")).append(">\n");
					}
				}
				if (row.length() > 0 && row.charAt(row.length() - 1) == '\n') {
					row.deleteCharAt(row.length() - 1);
				}
				writer.write(row.toString());
				writer.write("</Message>\n");
			}
			writer.write("</Content>");
		} catch (IOException e) {
			AuthAnalyzerExtension.api.logging().logToError("Error. Can not write data to XML file. " + e.getMessage());
			return false;
		}
		return true;
	}

	public boolean createHTML(File file, ArrayList<OriginalRequestResponse> originalRequestResponseList,
			ArrayList<Session> sessions, EnumSet<MainColumn> mainColumns, EnumSet<SessionColumn> sessionColumns) {
		try (FileWriter writer = new FileWriter(file)) {
			writer.write("""
					<html><style>\r
					table{table-layout:auto;width:100%;font-family: Arial, sans-serif;}\r
					th{padding-top:12px;padding-bottom:12px;text-align:left;background-color:#747272;color:white;}\r
					tr:nth-child(even){background-color:#f2f2f2;}td,th{border:1px solid #ddd;padding:8px;}\r
					div{max-width:600px;max-height:300px;overflow-y:auto;word-wrap:break-word;}\r
					</style><table><tr>""");
			// Write Title
			StringBuilder titleRow = new StringBuilder();
			for (MainColumn column : mainColumns) {
				titleRow.append("<th>").append(encodeHTML(column.getName())).append("</th>");
			}
			for (SessionColumn column : sessionColumns) {
				if (column != SessionColumn.BYPASS_STATUS) {
					titleRow.append("<th>").append(encodeHTML("Original " + column.getName())).append("</th>");
				}
			}
			for (Session session : sessions) {
				for (SessionColumn column : sessionColumns) {
					titleRow.append("<th>").append(encodeHTML(session.getName() + " " + column.getName()))
							.append("</th>");
				}
			}
			writer.write(titleRow.toString());
			writer.write("<tr>\n");

			// Write Body
			for (OriginalRequestResponse requestResponse : originalRequestResponseList) {
				writer.write("<tr>");
				HttpRequestResponse originalRequestResponse = requestResponse.getRequestResponse();
				HttpRequest originalRequest = originalRequestResponse == null
						? null
						: originalRequestResponse.request();
				StringBuilder row = new StringBuilder();
				for (MainColumn column : mainColumns) {
					String cellValue = getCellValue(column, requestResponse.getId(), originalRequest,
							originalRequestResponse, requestResponse.getComment());
					row.append("<td><div>").append(encodeHTML(cellValue)).append("</div></td>");
				}
				for (SessionColumn column : sessionColumns) {
					if (column != SessionColumn.BYPASS_STATUS) {
						String cellValue = getCellValue(column, requestResponse.getId(), originalRequestResponse, null);
						row.append("<td><div>").append(encodeHTML(cellValue)).append("</div></td>");
					}
				}
				for (Session session : sessions) {
					AnalyzerRequestResponse sessionRequestResponse = session.getRequestResponseMap()
							.get(requestResponse.getId());
					HttpRequestResponse sessionMessage = sessionRequestResponse == null
							? null
							: sessionRequestResponse.requestResponse();
					BypassConstants sessionBypassStatus = sessionRequestResponse == null
							? null
							: sessionRequestResponse.status();
					for (SessionColumn column : sessionColumns) {
						String startTag = "<td><div class='message'>";
						String cellValue = getCellValue(column, requestResponse.getId(), sessionMessage,
								sessionBypassStatus);
						String endTag = "</div></td>";
						if (column == SessionColumn.BYPASS_STATUS) {
							if (cellValue.equals(BypassConstants.SAME.getName())) {
								startTag = "<td style='background-color: rgba(255, 0, 0, 0.3)'><div class='message'>";
							}
							if (cellValue.equals(BypassConstants.SIMILAR.getName())) {
								startTag = "<td style='background-color:rgba(255, 165, 0, 0.3)'><div class='message'>";
							}
							if (cellValue.equals(BypassConstants.DIFFERENT.getName())) {
								startTag = "<td style='background-color:rgba(0, 255, 0, 0.3)'><div class='message'>";
							}
						}
						row.append(startTag).append(encodeHTML(cellValue)).append(endTag);
					}
				}
				writer.write(row.toString());
				writer.write("</tr>\n");
			}
			writer.write(
					"</table><br>Generated by " + Globals.EXTENSION_NAME + " Version " + Globals.VERSION + "</html>");
		} catch (IOException e) {
			AuthAnalyzerExtension.api.logging().logToError("Error. Can not write data to HTML file. " + e.getMessage());
			return false;
		}
		return true;
	}

	private String encodeHTML(String text) {
		if (text == null) {
			return "";
		}
		return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>");
	}

	private String setIntoCDATA(String text) {
		return "<![CDATA[" + text.replace("]]>", "]]><![CDATA[") + "]]>";
	}

	private String getCellValue(MainColumn column, Integer id, HttpRequest request, HttpRequestResponse requestResponse,
			String comment) {
		switch (column) {
			case ID :
				return String.valueOf(id);
			case METHOD :
				return request == null ? "" : request.method();
			case COMMENT :
				return comment == null ? "" : comment;
			case HOST :
				return requestResponse == null ? "" : requestResponse.httpService().host();
			case PATH :
				if (request == null) {
					return "";
				}
				String query = request.query();
				if (query == null || query.isEmpty()) {
					return request.pathWithoutQuery();
				} else {
					return request.pathWithoutQuery() + "?" + query;
				}
			default :
				return "";
		}
	}

	private String getCellValue(SessionColumn column, Integer id, HttpRequestResponse requestResponse,
			BypassConstants bypassStatus) {
		HttpResponse response = requestResponse == null ? null : requestResponse.response();
		switch (column) {
			case BYPASS_STATUS :
				return bypassStatus == null ? "N/A" : bypassStatus.getName();
			case REQUEST :
				if (requestResponse != null && requestResponse.request() != null) {
					return new String(requestResponse.request().toByteArray().getBytes());
				} else {
					return "";
				}
			case RESPONSE :
				if (response != null) {
					return new String(response.toByteArray().getBytes());
				} else {
					return "";
				}
			case STATUS_CODE :
				if (response != null) {
					return String.valueOf(response.statusCode());
				} else {
					return "-1";
				}
			case CONTENT_LENGTH :
				if (response != null) {
					return String.valueOf(response.body().length());
				} else {
					return "-1";
				}
			default :
				return "";
		}
	}

	public enum MainColumn {

		ID("ID"), METHOD("Method"), HOST("Host"), PATH("Path"), COMMENT("Comment");

		private final String name;

		public String getName() {
			return this.name;
		}

		MainColumn(String name) {
			this.name = name;
		}
	}

	public enum SessionColumn {

		BYPASS_STATUS("Bypass Status"), STATUS_CODE("Status Code"), CONTENT_LENGTH("Content Length"), REQUEST(
				"Request"), RESPONSE("Response");

		private final String name;

		// getter method
		public String getName() {
			return this.name;
		}

		SessionColumn(String name) {
			this.name = name;
		}
	}
}
