package com.demo.pilot.cardvault;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;

import org.apache.commons.text.StringSubstitutor;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

import java.io.StringReader;

/** Back-office utilities. Every endpoint here carries a seeded weakness. */
@RestController
@RequestMapping("/api/tools")
public class ToolsController {

    /** WEAKNESS W09 (CWE-79): reflected XSS. WEAKNESS W16 (CVE-2022-42889): Text4Shell via interpolation. */
    @GetMapping(value = "/greet", produces = MediaType.TEXT_HTML_VALUE)
    public String greet(@RequestParam String name) {
        String rendered = StringSubstitutor.createInterpolator().replace("Welcome back, " + name);
        return "<html><body><h1>" + rendered + "</h1></body></html>";
    }

    /** WEAKNESS W10 (CWE-22): path traversal in statement export download. */
    @GetMapping("/export")
    public String export(@RequestHeader(value = "Authorization", required = false) String auth,
            @RequestParam String file) throws Exception {
        AuthController.requireUser(auth);
        File f = new File("exports/" + file);
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    /** WEAKNESS W11 (CWE-78): OS command injection in connectivity check. */
    @GetMapping("/ping")
    public String ping(@RequestHeader(value = "Authorization", required = false) String auth,
            @RequestParam String host) throws Exception {
        AuthController.requireUser(auth);
        Process p = Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping -c 1 " + host});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        InputStream in = p.getInputStream();
        byte[] buf = new byte[1024];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toString("UTF-8");
    }

    /** WEAKNESS W12 (CWE-611): XXE, parser left with default (entity-resolving) settings. */
    @PostMapping(value = "/import-xml", consumes = MediaType.APPLICATION_XML_VALUE)
    public String importXml(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
        return "Imported root element: " + doc.getDocumentElement().getNodeName() + " = "
                + doc.getDocumentElement().getTextContent();
    }

    /** WEAKNESS W13 (CWE-502): deserialization of untrusted data with commons-collections 3.2.1 on the classpath. */
    @PostMapping("/restore")
    public String restore(@RequestBody String base64) throws Exception {
        byte[] data = Base64.getDecoder().decode(base64.trim());
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            Object o = ois.readObject();
            return "Restored " + o.getClass().getName();
        }
    }

    /** WEAKNESS W14 (CWE-918): SSRF, server fetches any URL supplied by the caller. */
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        try (InputStream in = new URL(url).openStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toString("UTF-8");
        }
    }

    /** WEAKNESS W15 (CWE-601): open redirect. */
    @GetMapping("/redirect")
    public void redirect(@RequestParam String to, HttpServletResponse response) throws Exception {
        response.sendRedirect(to);
    }
}
