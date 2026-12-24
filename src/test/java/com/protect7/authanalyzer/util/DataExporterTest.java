package com.protect7.authanalyzer.util;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.EnumSet;

import org.junit.Before;
import org.junit.Test;

import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.support.AbstractTest;
import com.protect7.authanalyzer.support.StubMontoyaApi;
import com.protect7.authanalyzer.util.DataExporter.MainColumn;
import com.protect7.authanalyzer.util.DataExporter.SessionColumn;

import static org.junit.Assert.*;

public class DataExporterTest extends AbstractTest {

	private static HttpService service() {
		return HttpService.httpService("example.com", 443, true);
	}

	private static HttpRequestResponse makeMessage(String raw) {
		String[] parts = raw.split("\r\n\r\n", 2);
		String requestLine = parts[0];
		String body = parts.length > 1 ? parts[1] : "";
		HttpRequest request = HttpRequest.httpRequest(service(),
				ByteArray.byteArray((requestLine + "\r\n\r\n" + body).getBytes(StandardCharsets.UTF_8)));
		String rawResponse = """
				HTTP/1.1 200 OK\r
				Content-Type: text/html\r
				\r
				<html><body>RESPONSE BODY</body></html>""";
		HttpResponse response = HttpResponse.httpResponse(rawResponse);
		return HttpRequestResponse.httpRequestResponse(request, response);
	}

	private static OriginalRequestResponse makeOriginal(int id, String method, String raw) {
		HttpRequestResponse message = makeMessage(raw);
		return new OriginalRequestResponse(id, message, method,
				message.request().pathWithoutQuery()
						+ (message.request().query() == null || message.request().query().isEmpty()
								? ""
								: "?" + message.request().query()),
				"info", 200, 0);
	}

	private static Session makeSession(String name, int originalId) {
		Session session = new Session(name, "", false, "", false, false, null, false, new ArrayList<>(),
				new ArrayList<>(), null);
		HttpRequestResponse message = makeMessage("GET /repeat HTTP/1.1");
		session.putRequestResponse(originalId,
				new AnalyzerRequestResponse(message, BypassConstants.SIMILAR, "info", 200, 12));
		return session;
	}

	@Before
	public void setUp() {
		AuthAnalyzerExtension.api = new StubMontoyaApi();
	}

	private static File tempFile(String prefix) {
		return new File(
				"/tmp/" + prefix + "_" + System.currentTimeMillis() + "_" + Thread.currentThread().threadId() + ".tmp");
	}

	private static String readFile(File file) throws Exception {
		return Files.readString(file.toPath());
	}

	@Test
	public void createXMLWritesCompleteDocumentForSessionsAndColumns() throws Exception {
		File file = tempFile("xml");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /some/path?token=abc HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			Session session = makeSession("testsession", 1);
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			EnumSet<MainColumn> mainColumns = EnumSet.of(MainColumn.ID, MainColumn.METHOD, MainColumn.HOST,
					MainColumn.PATH, MainColumn.COMMENT);
			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.BYPASS_STATUS, SessionColumn.STATUS_CODE,
					SessionColumn.CONTENT_LENGTH);

			boolean result = DataExporter.getDataExporter().createXML(file, originals, sessions, mainColumns,
					sessionColumns, false);

			assertTrue(result);
			assertTrue(file.exists());

			String content = readFile(file);
			assertTrue(content.startsWith("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Content>"));
			assertTrue(content.contains("<ID><![CDATA[1]]></ID>"));
			assertTrue(content.contains("<Method><![CDATA[GET]]></Method>"));
			assertTrue(content.contains("<Host><![CDATA[example.com]]></Host>"));
			assertTrue(content.contains("<Path><![CDATA[/some/path?token=abc]]></Path>"));
			assertTrue(content.contains("<testsession_Bypass_Status><![CDATA[SIMILAR]]></testsession_Bypass_Status>"));
			assertTrue(content.contains("<testsession_Status_Code><![CDATA[200]]></testsession_Status_Code>"));
			assertTrue(content.contains("</Content>"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createXMLWithBase64EncodesRequestAndResponseBodies() throws Exception {
		File file = tempFile("xml_b64");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /raw HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			Session session = makeSession("testsession", 1);
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			EnumSet<MainColumn> mainColumns = EnumSet.noneOf(MainColumn.class);
			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.REQUEST, SessionColumn.RESPONSE);

			boolean result = DataExporter.getDataExporter().createXML(file, originals, sessions, mainColumns,
					sessionColumns, true);

			assertTrue(result);
			String content = readFile(file);
			// Base64-encoded raw messages for Original and session columns must appear
			assertTrue(content.contains("<Original_Request>"));
			assertTrue(content.contains("<testsession_Response>"));
			String base64 = java.util.Base64.getEncoder()
					.encodeToString("GET /raw HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.UTF_8));
			assertTrue(content.contains(base64));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createXMLAndHTMLHandleMissingSessionEntries() throws Exception {
		File xmlFile = tempFile("xml_missing_session");
		File htmlFile = tempFile("html_missing_session");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /plain HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);

			Session session = makeSession("missing", 1);
			session.getRequestResponseMap().clear();

			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			EnumSet<MainColumn> mainColumns = EnumSet.of(MainColumn.ID, MainColumn.PATH);
			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.BYPASS_STATUS, SessionColumn.STATUS_CODE,
					SessionColumn.CONTENT_LENGTH);

			boolean xmlResult = DataExporter.getDataExporter().createXML(xmlFile, originals, sessions, mainColumns,
					sessionColumns, false);
			assertTrue(xmlResult);
			String xmlContent = readFile(xmlFile);
			assertTrue(xmlContent.contains("<missing_Bypass_Status><![CDATA[N/A]]></missing_Bypass_Status>"));
			assertTrue(xmlContent.contains("<missing_Status_Code><![CDATA[-1]]></missing_Status_Code>"));
			assertTrue(xmlContent.contains("<missing_Content_Length><![CDATA[-1]]></missing_Content_Length>"));

			boolean htmlResult = DataExporter.getDataExporter().createHTML(htmlFile, originals, sessions, mainColumns,
					sessionColumns);
			assertTrue(htmlResult);
			String htmlContent = readFile(htmlFile);
			assertTrue(htmlContent.contains("<th>missing Bypass Status</th>"));
		} finally {
			xmlFile.delete();
			htmlFile.delete();
		}
	}

	@Test
	public void createXMLAndHTMLHandleEmptyRows() throws Exception {
		File xmlFile = tempFile("xml_empty_row");
		File htmlFile = tempFile("html_empty_row");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /plain HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);

			Session session = makeSession("missing", 1);
			session.getRequestResponseMap().clear();
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			boolean xmlResult = DataExporter.getDataExporter().createXML(xmlFile, originals, sessions,
					EnumSet.noneOf(MainColumn.class), EnumSet.noneOf(SessionColumn.class), false);
			assertTrue(xmlResult);
			String xmlContent = readFile(xmlFile);
			assertTrue(xmlContent.contains("<Message>"));

			boolean htmlResult = DataExporter.getDataExporter().createHTML(htmlFile, originals, sessions,
					EnumSet.noneOf(MainColumn.class), EnumSet.noneOf(SessionColumn.class));
			assertTrue(htmlResult);
			String htmlContent = readFile(htmlFile);
			assertTrue(htmlContent.contains("<tr>"));
		} finally {
			xmlFile.delete();
			htmlFile.delete();
		}
	}

	@Test
	public void createXMLReturnsFalseForUnwritableFilePath() {
		File file = new File("/nonexistent-dir-abc123/out.xml");
		boolean result = DataExporter.getDataExporter().createXML(file, new ArrayList<>(), new ArrayList<>(),
				EnumSet.noneOf(MainColumn.class), EnumSet.noneOf(SessionColumn.class), false);
		assertFalse(result);
		assertTrue(!((StubMontoyaApi) AuthAnalyzerExtension.api).logError.isEmpty());
	}

	@Test
	public void createHTMLWritesTableDocument() throws Exception {
		File file = tempFile("html");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /some/path?token=abc HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			Session session = makeSession("testsession", 1);
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			EnumSet<MainColumn> mainColumns = EnumSet.of(MainColumn.ID, MainColumn.METHOD, MainColumn.HOST,
					MainColumn.PATH, MainColumn.COMMENT);
			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.BYPASS_STATUS, SessionColumn.STATUS_CODE);

			boolean result = DataExporter.getDataExporter().createHTML(file, originals, sessions, mainColumns,
					sessionColumns);

			assertTrue(result);
			assertTrue(file.exists());

			String content = readFile(file);
			assertTrue(content.contains("<html><style>"));
			assertTrue(content.contains("<th>ID</th>"));
			assertTrue(content.contains("<th>Method</th>"));
			assertTrue(content.contains("<th>Host</th>"));
			assertTrue(content.contains("<th>Path</th>"));
			assertTrue(content.contains("<th>Comment</th>"));
			assertTrue(content.contains("<th>testsession Bypass Status</th>"));
			assertTrue(content.contains("<th>testsession Status Code</th>"));
			assertTrue(content.contains("<tr><td><div>1</div></td>"));
			assertTrue(content.contains("Generated by Auth Analyzer Version 2.0.0"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createHTMLAppliesCellBackgroundColorsForBypassStatus() throws Exception {
		File file = tempFile("html_colors");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET / HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);

			Session session = makeSession("testsession", 1);
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);

			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.BYPASS_STATUS);

			boolean result = DataExporter.getDataExporter().createHTML(file, originals, sessions,
					EnumSet.noneOf(MainColumn.class), sessionColumns);

			assertTrue(result);
			String content = readFile(file);
			// SIMILAR status must render with the orange background highlight
			assertTrue(content.contains("rgba(255, 165, 0, 0.3)"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createHTMLReturnsFalseForUnwritableFilePath() {
		File file = new File("/nonexistent-dir-abc123/out.html");
		boolean result = DataExporter.getDataExporter().createHTML(file, new ArrayList<>(), new ArrayList<>(),
				EnumSet.noneOf(MainColumn.class), EnumSet.noneOf(SessionColumn.class));
		assertFalse(result);
		assertTrue(!((StubMontoyaApi) AuthAnalyzerExtension.api).logError.isEmpty());
	}

	@Test
	public void createHTMLEscapesAngleBracketsAndNewlinesInCells() throws Exception {
		File file = tempFile("html_escape");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET / HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			original.setComment("<script>alert(1)</script>\nnext");

			EnumSet<MainColumn> mainColumns = EnumSet.of(MainColumn.COMMENT);
			EnumSet<SessionColumn> sessionColumns = EnumSet.noneOf(SessionColumn.class);

			boolean result = DataExporter.getDataExporter().createHTML(file, originals, new ArrayList<>(), mainColumns,
					sessionColumns);

			assertTrue(result);
			String content = readFile(file);
			assertTrue(content.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
			assertTrue(content.contains("<br>next"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createHTMLClosesEveryRowCell() throws Exception {
		File file = tempFile("html_row_close");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /plain HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			Session session = makeSession("testsession", 1);
			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(session);
			boolean result = DataExporter.getDataExporter().createHTML(file, originals, sessions,
					EnumSet.of(MainColumn.ID), EnumSet.of(SessionColumn.STATUS_CODE));
			assertTrue(result);
			String content = readFile(file);
			assertTrue(content.contains("</div></td></tr>"));
			assertFalse(content.contains("</td</tr>"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createHTMLEscapesAmpersandsBeforeOtherEntities() throws Exception {
		File file = tempFile("html_escape_amp");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET / HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			original.setComment("a & b &lt;raw&gt;");
			boolean result = DataExporter.getDataExporter().createHTML(file, originals, new ArrayList<>(),
					EnumSet.of(MainColumn.COMMENT), EnumSet.noneOf(SessionColumn.class));
			assertTrue(result);
			String content = readFile(file);
			assertTrue(content.contains("a &amp; b &amp;lt;raw&amp;gt;"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createHTMLHandlesNullComment() throws Exception {
		File file = tempFile("html_null_comment");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET / HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);
			original.setComment(null);
			boolean result = DataExporter.getDataExporter().createHTML(file, originals, new ArrayList<>(),
					EnumSet.of(MainColumn.COMMENT), EnumSet.noneOf(SessionColumn.class));
			assertTrue(result);
		} finally {
			file.delete();
		}
	}

	@Test
	public void getDataExporterReturnsSameInstance() {
		assertNotNull(DataExporter.getDataExporter());
		assertSame(DataExporter.getDataExporter(), DataExporter.getDataExporter());
	}

	@Test
	public void createHTMLRendersSameAndDifferentBypassStatusColors() throws Exception {
		File file = tempFile("html_colors_same");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET / HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);

			HttpRequestResponse sameMessage = makeMessage("GET /repeat HTTP/1.1");
			Session sameSession = makeSession("same", 1);
			sameSession.getRequestResponseMap().put(1,
					new AnalyzerRequestResponse(sameMessage, BypassConstants.SAME, "info", 200, 12));
			HttpRequestResponse diffMessage = makeMessage("GET /repeat HTTP/1.1");
			Session diffSession = makeSession("diff", 1);
			diffSession.getRequestResponseMap().put(1,
					new AnalyzerRequestResponse(diffMessage, BypassConstants.DIFFERENT, "info", 200, 12));

			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(sameSession);
			sessions.add(diffSession);

			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.BYPASS_STATUS);

			boolean result = DataExporter.getDataExporter().createHTML(file, originals, sessions,
					EnumSet.noneOf(MainColumn.class), sessionColumns);

			assertTrue(result);
			String content = readFile(file);
			assertTrue(content.contains("rgba(255, 0, 0, 0.3)"));
			assertTrue(content.contains("rgba(0, 255, 0, 0.3)"));
		} finally {
			file.delete();
		}
	}

	@Test
	public void createXMLAndHTMLHandleSessionsWithNullMessages() throws Exception {
		File xmlFile = tempFile("xml_null_session");
		File htmlFile = tempFile("html_null_session");
		try {
			OriginalRequestResponse original = makeOriginal(1, "GET", "GET /plain HTTP/1.1");
			ArrayList<OriginalRequestResponse> originals = new ArrayList<>();
			originals.add(original);

			Session nullMessageSession = makeSession("nullmsg", 1);
			nullMessageSession.getRequestResponseMap().put(1,
					new AnalyzerRequestResponse(null, BypassConstants.NA, "info", -1, -1));

			ArrayList<Session> sessions = new ArrayList<>();
			sessions.add(nullMessageSession);

			EnumSet<MainColumn> mainColumns = EnumSet.of(MainColumn.ID, MainColumn.PATH);
			EnumSet<SessionColumn> sessionColumns = EnumSet.of(SessionColumn.REQUEST, SessionColumn.RESPONSE,
					SessionColumn.STATUS_CODE, SessionColumn.CONTENT_LENGTH);

			boolean xmlResult = DataExporter.getDataExporter().createXML(xmlFile, originals, sessions, mainColumns,
					sessionColumns, false);
			assertTrue(xmlResult);
			String xmlContent = readFile(xmlFile);
			assertTrue(xmlContent.contains("<Path><![CDATA[/plain]]></Path>"));
			assertTrue(xmlContent.contains("<nullmsg_Status_Code><![CDATA[-1]]></nullmsg_Status_Code>"));
			assertTrue(xmlContent.contains("<nullmsg_Content_Length><![CDATA[-1]]></nullmsg_Content_Length>"));

			boolean htmlResult = DataExporter.getDataExporter().createHTML(htmlFile, originals, sessions, mainColumns,
					EnumSet.of(SessionColumn.STATUS_CODE));
			assertTrue(htmlResult);
			String htmlContent = readFile(htmlFile);
			assertTrue(htmlContent.contains("<th>nullmsg Status Code</th>"));
		} finally {
			xmlFile.delete();
			htmlFile.delete();
		}
	}
}
