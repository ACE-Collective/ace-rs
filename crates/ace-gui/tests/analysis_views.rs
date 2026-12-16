use crate::common::*;

/// A module's result, as its own test wrote it (`ace_testkit::check_view_fixture`).
fn view_fixture(name: &str) -> ace_results::ResultEnvelope<serde_json::Value> {
    let path = ace_testkit::manifest_dir().join(format!("tests/fixtures/{name}.json"));
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{} reads: {e}", path.display()));
    serde_json::from_str(&text).expect("a result envelope")
}

/// PLAN.md 5.9's Done check: each ported module's view draws the module's own result, which its tests
/// keep as a fixture from a reference dump or a sample, with the content that matters in it.
#[test]
fn each_module_s_view_draws_its_fixture() {
    let views = Views::builtin();
    let fixtures = [
        "email_pdf_attachment",
        "archive_test_zip",
        "yara_test_zip_attachment",
        "rdap_fqdn_example_com",
        "dns_fqdn_example_com",
        "snort_sig_9000001",
        "brocess_frequent_conversation",
        "brocess_email_thread",
        "nrd_fqdn_ace4_fresh_com",
        "user_jdoe",
        "splunk_clicker_click_example_com",
        "splunk_proxy_domain_lookup",
        "olevba_receipt_doc",
        "rtfole_objects_rtf",
        "msoffice_encrypted_agile_docx",
        "xlm_obfuscated_xlsm",
        "pcode_receipt_doc",
        "pdf_encrypted_aes_128",
        "urls_page_html",
        "iocs_report_txt",
        "file_type_script_js",
        "file_hash_notes_zip",
        "binary_nul_rtf",
        "lnk_shortcut",
        "x509_cert_pem",
        "dhash_brand_jpg",
        "command_line_encoded_short",
        "file_path_user_path",
        "file_location_windows",
        "network_two_networks",
        "parse_url_full",
        "idna_unicode",
        "email_address_fqdn_plain",
        "protected_url_safelinks",
        "protected_url_one_drive",
        "html_data_url_page",
        "mhtml_page",
        "html_js_scripts",
        "har_session",
        "onenote_two_files",
        "active_mime_ole",
        "hidden_mime_bin",
        "xml_binary_flat",
        "xml_plain_text_document",
        "office_xml_rel_external",
        "officeparser_native",
        "extracted_ole_payload",
        "mse_invoice_vbe",
        "extracted_rtf_payload",
        "vbscript_many_same",
        "nowhitespace_spaced",
        "zip_encryption_aes256",
        "rar_encryption_rar5_headers",
        "pdf_encryption_aes_256",
        "lure_url_button",
        "mailbox_lure_button",
        "attachment_macro_attachment",
        "link_lure_button",
        "email_archive_o365_journaled",
        "message_id_archived_2",
        "pdftotext_qr_code_pdf",
        "pdf_link_text_links",
        "exif_doc_docx",
        "qrcode_qr_code_pdf",
        "ocr_text_plain",
        "ssdeep_edited_little",
        "java_class_decompiler_class",
        "upx_cmd_upx",
        "autoit_hello_autoit",
        "de4dot_hello_dotnet",
        "ilspy_hello_dotnet",
        "dmg_analyzer_script_app",
        "cve_2021_30657_analyzer_script_app",
        "pcap_analyzer_network",
        "pcap_dns_network",
        "pcap_tls_http_tls",
        "pcap_http_http_tls",
        "pcap_files_many_files",
        "pcap_tls_decryption_http_tls",
        "tls_keylog_sslkeylog",
        "observable_detection_flagged",
        "observable_detection_not_flagged",
        "user_defined_tagging_tagged",
        "user_defined_tagging_untagged",
        "site_tagger_two_rows",
        "observable_modifier_recipient_domain",
        "javascript_deobfuscation_blob_redirect",
        "phishkit_url_scan",
    ];
    let mut types = BTreeSet::new();
    for name in fixtures {
        let result = view_fixture(name);
        types.insert((result.analysis_type().to_owned(), result.schema_version()));
        let html = drawn(&views, &result);
        match name {
            "email_pdf_attachment" => contains_all(
                &html,
                &[
                    "<h3>Email Summary</h3>",
                    "<tr><th>From</th><td>John Davison &#60;unixfreak0037@gmail.com&#62;</td></tr>",
                    "<tr><th>To</th><td>jwdavison@company.com</td></tr>",
                    "<tr><th>Subject (Decoded)</th><td>canary #1</td></tr>",
                    "<tr><th>Message ID</th><td>&#60;CANTOGZuWahvYOEr0NwPELF5ASriGNWjfVsWhMSE_ekiSVw1RbA@mail.gmail.com&#62;</td></tr>",
                    "<td>spectre.pdf</td><td>application/pdf</td><td>131872</td>",
                    "<summary>Raw Email Headers</summary>",
                    "Received: from CY4PR20CA0037.namprd20.prod.outlook.com",
                ],
            ),
            "archive_test_zip" => contains_all(
                &html,
                &[
                    "<tr><th>file_count</th><td>1</td></tr>",
                    "<li>Faktura.FS.17.9.20_2018_2_13_AI02668779.pdf.js</li>",
                ],
            ),
            "yara_test_zip_attachment" => {
                contains_all(
                    &html,
                    &[
                        "<h3>ace_rs_fixture_zip_attachment</h3>",
                        "<h3>ace_rs_fixture_zip_any</h3>",
                        "<code>test.zip</code>",
                        "string <b>$local_file_header</b> value <b class=\"yara-value\">PK<span class=\"yara-ws\">\u{2403}</span><span class=\"yara-ws\">\u{2404}</span></b>",
                        // the match marked in both columns of its dump, as ace3's
                        "00000000  <mark>50 4b 03 04</mark> 14 00",
                        "|<mark>PK..</mark>.......3.5.Z|",
                        "<span class=\"yara-meta-line\">    &#34;meta_tags&#34;: &#34;type=email.attachment&#34;,</span>",
                    ],
                );
            }
            "rdap_fqdn_example_com" => contains_all(
                &html,
                &[
                    "<tr><th>domain_name</th><td>EXAMPLE.COM</td></tr>",
                    "<tr><th>datetime_created</th><td>1995-08-14 04:00:00+00:00</td></tr>",
                    "<tr><th>datetime_expiration</th><td>2027-08-13 04:00:00+00:00</td></tr>",
                    "<tr><th>datetime_of_last_update</th><td>2026-08-14 08:01:43+00:00</td></tr>",
                    "<tr><th>name_servers</th><td>ELLIOTT.NS.CLOUDFLARE.COM, HERA.NS.CLOUDFLARE.COM</td></tr>",
                    "<summary>rdap_raw_json</summary>",
                    "&#34;ldhName&#34;: &#34;EXAMPLE.COM&#34;",
                ],
            ),
            "dns_fqdn_example_com" => contains_all(
                &html,
                &[
                    "<tr><th>status</th><td>ok</td></tr>",
                    "<tr><th>ip_address</th><td>192.0.2.10</td></tr>",
                    "<tr><th>all_resolutions</th><td>192.0.2.10, 192.0.2.2</td></tr>",
                    "<tr><th>mx</th><td>backup.example.com, mail.example.com</td></tr>",
                    "<tr><th>wildcard_dns</th><td>false</td></tr>",
                ],
            ),
            "snort_sig_9000001" => contains_all(
                &html,
                &[
                    "<tr><th>signature_id</th><td>9000001 rev 3</td></tr>",
                    "<pre class=\"wrap\">alert http $HOME_NET any -&#62; $EXTERNAL_NET any (msg:&#34;ACE_RS TEST fixture beacon&#34;;",
                ],
            ),
            "nrd_fqdn_ace4_fresh_com" => {
                // the age is counted to the day the fixture was written, so it is read from it
                let age = result.details["age_created_in_days"]
                    .as_str()
                    .expect("an age");
                contains_all(
                    &html,
                    &[
                        "<tr><th>is_nrd</th><td>true</td></tr>",
                        "<tr><th>datetime_created</th><td>2026-11-01 12:30:00+00:00</td></tr>",
                        &format!("<tr><th>age_created_in_days</th><td>{age}</td></tr>"),
                        "<tr><th>lookup_protocol</th><td>rdap</td></tr>",
                    ],
                );
            }
            "splunk_clicker_click_example_com" => contains_all(
                &html,
                &[
                    "rel=\"noopener noreferrer\">Open in Splunk</a>",
                    "<strong>Did anyone click this URL or visit this domain?</strong>",
                    "<td>2026-11-08T10:00:00.1234567Z</td><td>alice@example.com</td><td>ClickAllowed</td>",
                    "<td>splunk:proxy</td>",
                ],
            ),
            "user_jdoe" => contains_all(
                &html,
                &[
                    "<tr><th>Name</th><td>Doe, John</td></tr>",
                    "<tr><th>Email</th><td><a href=\"mailto:John.Doe@company.example\">John.Doe@company.example</a></td></tr>",
                    "<tr><th>Password Last Set</th><td>2022-06-18 04:26:40+00:00</td></tr>",
                    "<tr><th>Manager</th><td>Smith, Alice</td></tr>",
                    "<tr><td>VPN Users</td><td>Groups</td><td>company.example</td></tr>",
                    "&#34;objectSid&#34;: &#34;S-1-5-21-67305985-134678021-202050057-1105&#34;",
                ],
            ),
            "brocess_frequent_conversation" => contains_all(
                &html,
                &[
                    "<tr><th>source_count</th><td>10</td></tr>",
                    "<tr><th>dest_count</th><td>7</td></tr>",
                ],
            ),
            "brocess_email_thread" => contains_all(
                &html,
                &[
                    "<tr><th>Subject</th><td>quarterly invoice</td></tr>",
                    "In-Reply-To / References:",
                    "<h3>Email conversation</h3>",
                    "**examp1e.com** (looks like example.com)",
                    "<code>examp1e.com</code> looks like <code>example.com</code>",
                    "Jaro-Winkler 0.9636, visually confusable",
                    "<code>alice@examp1e.com</code> &rarr; <code>alice@example.com</code> (identical local part)",
                    "<td>3 &larr;</td>",
                    "<mark><code>alice@examp1e.com</code></mark>",
                    "reply-to:</span> <mark><code>alice.vendor@ex\u{430}mple.com</code></mark>",
                    "not attributable to a specific message: <code>accounts@example.com</code>",
                ],
            ),
            "splunk_proxy_domain_lookup" => contains_all(
                &html,
                &[
                    "<strong>Was this domain seen in proxy logs?</strong>",
                    "<summary>Show Query</summary>",
                    "hostname=&#34;www.example.com&#34;",
                    "<th>src_ip</th>",
                    "<td title=\"192.0.2.10\">192.0.2.10</td>",
                    "<td title=\"https://www.example.com/login\">https://www.example.com/login</td>",
                    "<summary>Raw Details</summary>",
                ],
            ),
            "olevba_receipt_doc" => contains_all(
                &html,
                &[
                    "<tr><th>type</th><td>OLE</td></tr>",
                    "autoexec=1, base64 string=1, hex string=1, suspicious=1",
                    "<h3>ThisDocument.cls</h3>",
                    "<tr><th>stream_path</th><td>Macros/VBA/ThisDocument</td></tr>",
                    "Private Sub Document_Open()",
                    "<h3>mirtans.bas</h3>",
                ],
            ),
            "rtfole_objects_rtf" => contains_all(
                &html,
                &[
                    "<tr><th>return_code</th><td>0</td></tr>",
                    "<li>objects.rtf.rtfobj/objects.rtf_payload.exe</li>",
                    "<li>objects.rtf.rtfobj/objects.rtf_café.txt</li>",
                    "<summary>stdout</summary>",
                    "URL extracted: http://example.com/a.hta",
                ],
            ),
            "msoffice_encrypted_agile_docx" => contains_all(
                &html,
                &[
                    "<tr><th>password</th><td><code>Secr3tPw</code></td></tr>",
                    "<tr><th>email</th><td>true</td></tr>",
                    "VelvetSweatshop\n",
                    "The password is Secr3tPw",
                ],
            ),
            "xlm_obfuscated_xlsm" => {
                contains_all(&html, &["<tr><th>cell_count</th><td>13</td></tr>"]);
            }
            "pcode_receipt_doc" => {
                contains_all(&html, &["<tr><th>line_count</th><td>1578</td></tr>"]);
            }
            "pdf_encrypted_aes_128" => contains_all(
                &html,
                &[
                    "<tr><th>filter</th><td>/Standard</td></tr>",
                    "<tr><th>method</th><td>aes</td></tr>",
                    "<tr><th>bits</th><td>128</td></tr>",
                    "<tr><th>modify_assembly</th><td>false</td></tr>",
                ],
            ),
            "urls_page_html" => contains_all(
                &html,
                &[
                    "<tr><th>urls</th><td>10</td></tr>",
                    "<li>https://visible.example.org/page</li>",
                    "<summary>example.com (8)</summary>",
                    "<li>https://base.example.com/dir/login.php?u=1</li>",
                ],
            ),
            "iocs_report_txt" => contains_all(
                &html,
                &[
                    "<tr><th>total_count</th><td>15</td></tr>",
                    "<h3>cve</h3>",
                    "<li>198.51.100.23</li>",
                    "<h3>ignored</h3>",
                ],
            ),
            "file_type_script_js" => contains_all(
                &html,
                &[
                    "<tr><th>mime</th><td>text/plain</td></tr>",
                    "<tr><th>is_zip_file</th><td>false</td></tr>",
                ],
            ),
            "file_hash_notes_zip" => contains_all(&html, &["<tr><th>sha256</th><td>"]),
            "binary_nul_rtf" => contains_all(&html, &["No details"]),
            "lnk_shortcut" => contains_all(&html, &["<tr><th>target</th><td>"]),
            "x509_cert_pem" => contains_all(
                &html,
                &[
                    "<tr><th>common_name</th><td>*.login.example.com</td></tr>",
                    "<tr><th>san_ip_addresses</th><td>192.0.2.10</td></tr>",
                ],
            ),
            "dhash_brand_jpg" => contains_all(
                &html,
                &["<tr><th>score</th><td>brand.png: 98.24% of 90.00%</td></tr>"],
            ),
            "command_line_encoded_short" => contains_all(
                &html,
                &["<tr><th>base64_payloads</th><td>command_line_base64_payload.bin</td></tr>"],
            ),
            "file_path_user_path" => contains_all(
                &html,
                &[
                    "<tr><th>file_name</th><td>evil.exe</td></tr>",
                    "<tr><th>user_name</th><td>alice</td></tr>",
                ],
            ),
            "file_location_windows" => {
                contains_all(&html, &["<tr><th>hostname</th><td>WS-0042</td></tr>"])
            }
            "network_two_networks" => contains_all(
                &html,
                &[
                    "<tr><th>network</th><td>corporate</td></tr>",
                    "<tr><th>network</th><td>lab</td></tr>",
                ],
            ),
            "parse_url_full" => contains_all(
                &html,
                &[
                    "<tr><th>netloc</th><td>www.example.com</td></tr>",
                    "<tr><th>query</th><td>a=1&#38;b=%20x+y</td></tr>",
                ],
            ),
            "idna_unicode" => {
                contains_all(&html, &["<tr><th>idna</th><td>xn--mnchen-3ya.de</td></tr>"])
            }
            "email_address_fqdn_plain" => {
                contains_all(&html, &["<tr><th>domain</th><td>example.com</td></tr>"])
            }
            "protected_url_safelinks" => contains_all(
                &html,
                &[
                    "<tr><th>protection_type</th><td>safelinks_outlook</td></tr>",
                    "<tr><th>extracted_url</th><td>https://evil.example.com/page</td></tr>",
                ],
            ),
            "protected_url_one_drive" => contains_all(
                &html,
                &["<tr><th>protection_type</th><td>one_drive</td></tr>"],
            ),
            "html_data_url_page" => contains_all(&html, &["<tr><th>count</th><td>6</td></tr>"]),
            "mhtml_page" => contains_all(
                &html,
                &[
                    "<tr><th>extracted_file</th><td>50e0640b44315641c34a09463dd53e2dc0f4e808446ffb4e2422646faa82ad30</td></tr>",
                ],
            ),
            "html_js_scripts" => contains_all(
                &html,
                &[
                    "<tr><th>script_count</th><td>13</td></tr>",
                    "<tr><th>extracted_url</th><td>https://cdn.example.com/lib/jquery.min.js</td></tr>",
                ],
            ),
            "har_session" => contains_all(
                &html,
                &[
                    "<tr><th>creator</th><td>WebInspector 537.36</td></tr>",
                    "<tr><th>entry_count</th><td>19</td></tr>",
                ],
            ),
            "onenote_two_files" => contains_all(
                &html,
                &[
                    "<tr><th>extracted_file</th><td>e9b4ff075e05eb59b9ff8037003dbf17321d0eb75b9a56b738c6789fee69ee5b</td></tr>",
                ],
            ),
            "active_mime_ole" => contains_all(
                &html,
                &["<tr><th>extracted_file</th><td>ole.mso.activemime</td></tr>"],
            ),
            "hidden_mime_bin" => contains_all(
                &html,
                &["<tr><th>extracted_file</th><td>hidden.bin.mime/extracted-1</td></tr>"],
            ),
            "xml_binary_flat" => contains_all(
                &html,
                &[
                    "<tr><th>extracted_file</th><td>files/flat.xml.xml/word/media/image1.png</td></tr>",
                ],
            ),
            "xml_plain_text_document" => contains_all(
                &html,
                &[
                    "<tr><th>xml_plain_text</th><td>invoice.docx.extracted/word/document.xml.noxml</td></tr>",
                ],
            ),
            "office_xml_rel_external" => contains_all(
                &html,
                &["<tr><th>url</th><td>file:///C:/Users/Public/evil.hta</td></tr>"],
            ),
            "officeparser_native" => contains_all(
                &html,
                &[
                    "<tr><th>extracted_file</th><td>payload.vbs</td></tr>",
                    "<tr><th>extracted_file</th><td>Module1.bas</td></tr>",
                ],
            ),
            "extracted_ole_payload" => contains_all(
                &html,
                &["<tr><th>suspect_file</th><td>native.doc.officeparser/payload.vbs</td></tr>"],
            ),
            "mse_invoice_vbe" => contains_all(
                &html,
                &["<tr><th>analysis_output</th><td>invoice.vbe.decrypted.vbs</td></tr>"],
            ),
            "extracted_rtf_payload" => contains_all(&html, &["No details"]),
            "vbscript_many_same" => contains_all(
                &html,
                &[
                    "<tr><th>total_hex_strings</th><td>101</td></tr>",
                    "<tr><th>largest_hex_string</th><td>60</td></tr>",
                    "<tr><th>percentage_of_hex_strings</th><td>87.48451053283766</td></tr>",
                ],
            ),
            "nowhitespace_spaced" => contains_all(&html, &["<tr><th>count</th><td>16</td></tr>"]),
            "zip_encryption_aes256" => contains_all(
                &html,
                &[
                    "<tr><th>password</th><td><code>Aes256Pw</code></td></tr>",
                    "<tr><th>email</th><td>true</td></tr>",
                    "The password for the attached file is Aes256Pw",
                ],
            ),
            "rar_encryption_rar5_headers" => contains_all(
                &html,
                &[
                    "<tr><th>password</th><td><code>Rar5Head</code></td></tr>",
                    "Rar5Head\n",
                ],
            ),
            "pdf_encryption_aes_256" => contains_all(
                &html,
                &[
                    "<tr><th>password</th><td><code>Aes256Us</code></td></tr>",
                    "<summary>word_list (52)</summary>",
                ],
            ),
            "lure_url_button" => contains_all(
                &html,
                &[
                    "<tr><th>email</th><td>Action required: verify your mailbox</td></tr>",
                    "<code>https://login.lure-example.net/verify?id=7</code> <span class=\"muted\">(80)</span>",
                    "clickable link with text &#39;<b>Verify your mailbox</b>&#39;; styled as a button",
                    "other candidates</summary>",
                    "carries 1 URL: <b>docs.lure-example.net/open?d=1</b>",
                ],
            ),
            "mailbox_lure_button"
            | "attachment_macro_attachment"
            | "link_lure_button"
            | "message_id_archived_2" => contains_all(&html, &["No details"]),
            "email_archive_o365_journaled" => contains_all(
                &html,
                &["<tr><th>hash</th><td>c09769d5f85a2ad6ec1e1cc8196b0c413fa45"],
            ),
            "pdftotext_qr_code_pdf" => contains_all(
                &html,
                &[
                    "<tr><th>output_path</th><td>5ae85ff95b5a1314ed5c8432f8320c91847d4bc6ee64f0c8269a6a7145759a81</td></tr>",
                ],
            ),
            "pdf_link_text_links" => contains_all(
                &html,
                &[
                    "<tr><th>link</th><td>page 1: https://example.com/invoice; text: View invoice online; line: View invoice online</td></tr>",
                    "<tr><th>link</th><td>page 1: https://example.com/contents; text: Pay now</td></tr>",
                    "<tr><th>link</th><td>page 1: https://example.com/nothing</td></tr>",
                ],
            ),
            // a tag's value is escaped, as anything from the file is
            "exif_doc_docx" => {
                contains_all(
                    &html,
                    &[
                        "<tr><th>tag</th><td>File:FileType = DOCX</td></tr>",
                        "<tr><th>tag</th><td>XMP:Creator = &#60;script&#62;Anderson&#60;/script&#62;</td></tr>",
                    ],
                );
                assert!(!html.contains("<script>Anderson"), "{html}");
            }
            "qrcode_qr_code_pdf" => contains_all(
                &html,
                &["<tr><th>extracted_text</th><td>https://sever.emmetcrcs.org/#</td></tr>"],
            ),
            "ocr_text_plain" => contains_all(&html, &["<tr><th>ocr</th><td>text found</td></tr>"]),
            "ssdeep_edited_little" => {
                contains_all(&html, &["<tr><th>match</th><td>base_text (97%)</td></tr>"])
            }
            "java_class_decompiler_class" => contains_all(
                &html,
                &[
                    "<tr><th>decompiled_file</th><td>VxUGJsAplRNavewkjKujp.class-0-decompiled.java</td></tr>",
                ],
            ),
            "upx_cmd_upx" => contains_all(
                &html,
                &["<tr><th>output_file</th><td>cmd-upx.exe.upx.exe</td></tr>"],
            ),
            "autoit_hello_autoit" => contains_all(
                &html,
                &[
                    "<tr><th>output_dir</th><td>hello_autoit.exe.autoit</td></tr>",
                    "<tr><th>script</th><td>script_1.au3</td></tr>",
                ],
            ),
            // what de4dot prints holds a file's name, which is escaped
            "de4dot_hello_dotnet" => {
                contains_all(
                    &html,
                    &[
                        "<tr><th>deobfuscated</th><td>yes</td></tr>",
                        "Detected Unknown Obfuscator (/tmp/ace-rs-task/&#60;b&#62;hello_dotnet.dll)",
                    ],
                );
                assert!(!html.contains("<b>hello"), "{html}");
            }
            "ilspy_hello_dotnet" => contains_all(&html, &["<tr><th>exit_code</th><td>0</td></tr>"]),
            // what dmg2img prints holds the file's name, which is escaped
            "dmg_analyzer_script_app" => {
                contains_all(
                    &html,
                    &[
                        "<tr><th>image_file</th><td>script_app.img</td></tr>",
                        "<tr><th>file</th><td>2026-11-10 18:28:44 .....          105         4096  Installer/Payload.app/Contents/MacOS/Payload</td></tr>",
                        "/tmp/ace-rs-task/&#60;b&#62;script_app.dmg --&#62; image.img",
                    ],
                );
                assert!(!html.contains("<b>script_app"), "{html}");
            }
            "cve_2021_30657_analyzer_script_app" => contains_all(
                &html,
                &["<tr><th>suspect_file</th><td>Payload (text/x-shellscript)</td></tr>"],
            ),
            "pcap_analyzer_network" => contains_all(
                &html,
                &[
                    "<p>network.pcap · pcap · 870 B · Ethernet, 1 interface · 5 packets · 2026-01-01 00:00:00 to 00:00:04 UTC (4.0 s)</p>",
                    "<h3>Hostnames</h3>",
                    "<tr><td>pcap-workstation</td><td>dhcp</td><td>02:00:00:aa:00:01</td></tr>",
                    "<tr><td>10.20.30.40</td><td>4</td><td>456</td></tr>",
                    "<tr><td>udp</td><td>10.20.30.40:53001</td><td>10.20.30.1:53</td><td>2</td><td>261 bytes</td><td>2</td><td>1</td></tr>",
                ],
            ),
            "pcap_dns_network" => contains_all(
                &html,
                &[
                    "<tr><td>www.pcap-dns.example</td><td>198.51.100.7, cdn.pcap-dns.example</td><td>1</td><td>1</td></tr>",
                ],
            ),
            "pcap_tls_http_tls" => contains_all(
                &html,
                &[
                    "<p>http_tls.pcapng · pcapng · 11.38 KB · Ethernet, 1 interface · 41 packets",
                    "written by Dumpcap (Wireshark) 4.4.19</p>",
                    "<td>127.0.0.1:18443</td><td>pcap-tls12.example</td><td>t12d2708h1_a2460661a67a_eed5f1524d5c</td>",
                    "pcap-tls.example (SAN: pcap-tls12.example, pcap-tls13.example) \u{2014} self-signed",
                ],
            ),
            "pcap_http_http_tls" => contains_all(
                &html,
                &[
                    "<tr><td>GET</td><td>http://pcap-http.example:18080/payload.txt</td><td>200</td><td>text/plain</td><td>pcap-fixture-agent/1.0</td></tr>",
                ],
            ),
            "pcap_files_many_files" => contains_all(
                &html,
                &[
                    "<h3>Carved Files</h3>",
                    "<td>http</td><td>copy.txt</td><td>63</td>",
                    "<td>imf</td><td>carved over smtp.eml</td>",
                ],
            ),
            "pcap_tls_decryption_http_tls" => contains_all(
                &html,
                &[
                    "<h3>Key Sources</h3>",
                    "<td>sslkeylog.txt</td><td>76f3b3e668343641d138e1121f7be54778c87bf38fe98f27723be8be971ff8e3</td>",
                    "<td>https://pcap-tls13.example:18444/secret13.txt</td>",
                ],
            ),
            "tls_keylog_sslkeylog" => {
                contains_all(&html, &["<tr><td>CLIENT_RANDOM</td><td>1</td></tr>"])
            }
            "observable_detection_flagged" => {
                contains_all(&html, &["<tr><th>for_detection</th><td>yes</td></tr>"])
            }
            "observable_detection_not_flagged" => {
                contains_all(&html, &["<tr><th>for_detection</th><td>no</td></tr>"])
            }
            "user_defined_tagging_tagged" => contains_all(
                &html,
                &[
                    "<tr><th>tag</th><td>phish_infra</td></tr>",
                    "<tr><th>tag</th><td>watchlist</td></tr>",
                ],
            ),
            "user_defined_tagging_untagged" => {
                contains_all(&html, &["<tr><th>tags_added</th><td>none</td></tr>"])
            }
            "site_tagger_two_rows" => contains_all(
                &html,
                &[
                    "<tr><th>tag</th><td>first</td></tr>",
                    "<tr><th>tag</th><td>third</td></tr>",
                ],
            ),
            // ace3's tree of the e2e email, under tests/e2e/site/overlay.yaml's rules
            "observable_modifier_recipient_domain" => contains_all(
                &html,
                &[
                    "<tr><th>rule</th><td>e2e recipient domain (2f0c8a9e-6b0d-4c55-9a51-0e1d2c3b4a01): \
                     add_detection_points: the observable modifier marked a recipient&#39;s domain; \
                     add_tags: modifier_recipient_domain; set_display_type: Recipient Domain; \
                     set_display_value: recipient</td></tr>",
                ],
            ),
            "javascript_deobfuscation_blob_redirect" => contains_all(
                &html,
                &[
                    "<tr><th>event_count</th><td>6</td></tr>",
                    "<tr><th>extracted_file</th><td>blob_redirect.js.blob_0.html</td></tr>",
                    "<tr><th>webcrack_status</th><td>applied</td></tr>",
                ],
            ),
            // what the kit's page served is escaped, as anything from a scan is
            "phishkit_url_scan" => contains_all(
                &html,
                &[
                    "<tr><th>scan_result</th><td>successfully scanned url(https://kit.evil.example/start)</td></tr>",
                    "downloads/invoice.zip</td></tr>",
                    "&#34;final_route&#34;: &#34;none&#34;",
                ],
            ),
            other => panic!("no checks for {other}"),
        }
    }
    let with_views: BTreeSet<(String, u32)> = views
        .types()
        .map(|(name, v)| (name.to_owned(), v))
        .collect();
    assert_eq!(
        types, with_views,
        "a fixture for each view, and a view for each fixture"
    );
}

/// A module's text is escaped wherever a view puts it, bytes read as ace3 shows them, and what's large is
/// cut with a note.
#[test]
fn a_view_escapes_bytes_and_bounds_what_a_module_wrote() {
    use ace_gui::analysis::{MAX_HIGHLIGHTED_MATCHES, MAX_MATCHES, MAX_TEXT};
    use base64::Engine as _;
    let views = Views::builtin();
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let hostile = "<script>alert(1)</script>\"'&";
    let matches = MAX_MATCHES + 5;
    let context: Vec<serde_json::Value> = (0..matches)
        .map(|i| serde_json::json!([i, "$s<b>", {"base64": b64(b" \n\x00\xff<i>")}, "00000000  <dump>"]))
        .collect();
    let match_context: Vec<serde_json::Value> = (0..matches)
        .map(|_| serde_json::json!({"data": {"base64": b64(b"ab <i>\x00")}, "match_offset": 2, "match_length": 3}))
        .collect();
    let yara = serde_json::json!({"scan_results": [{
        "rule": hostile, "namespace": hostile, "meta": {"k": hostile}, "tags": [hostile],
        "commit": null, "target": hostile,
        "strings": [[0, "$s<b>", {"base64": b64(b"x")}]],
        "context": context, "match_context": match_context,
    }]});
    let html = drawn(
        &views,
        &serde_json::from_value(serde_json::json!({
            "analysis_type": "yara_scan_results", "schema_version": 1, "details": yara,
        }))
        .expect("a result"),
    );
    assert!(
        !html.contains("<script>")
            && !html.contains("$s<b>")
            && !html.contains("<i>")
            && !html.contains("<dump>")
    );
    assert!(html.contains("<h3>&#60;script&#62;alert(1)&#60;/script&#62;&#34;&#39;&#38;</h3>"));
    // a space, a newline, a NUL, 0xff and markup, as ace3 draws them
    assert!(html.contains(
        "<span class=\"yara-sp\"> </span><span class=\"yara-ws\">\u{240a}</span><span class=\"yara-ws\">\u{2400}</span>\u{ff}&#60;i&#62;"
    ));
    assert!(html.contains("|ab<mark> &#60;i</mark>&#62;.|"));
    assert_eq!(
        html.matches("<pre class=\"yara-hexdump\">").count(),
        MAX_MATCHES
    );
    assert_eq!(html.matches("<mark>").count(), MAX_HIGHLIGHTED_MATCHES * 2);
    assert!(
        html.contains("00000000  &#60;dump&#62;"),
        "past the highlighted ones, the dump as stored"
    );
    assert!(html.contains("5 more matches not shown."));

    let long = "x".repeat(MAX_TEXT + 10);
    let olevba = serde_json::json!({"type": hostile, "keyword_summary": {hostile: 1}, "macros": [{
        "file_name": {"base64": b64(b"a\xffb")}, "stream_path": hostile, "vba_filename": hostile,
        "vba_code": format!("{hostile}{long}"), "local_path": "0".repeat(64),
    }]});
    let html = drawn(
        &views,
        &serde_json::from_value(serde_json::json!({
            "analysis_type": "olevba_analysis", "schema_version": 1, "details": olevba,
        }))
        .expect("a result"),
    );
    assert!(!html.contains("<script>"));
    assert!(
        html.contains("<tr><th>file_name</th><td>a\\xffb</td></tr>"),
        "{html}"
    );
    assert!(html.contains("38 more bytes of code not shown."), "{html}");
    assert!(html.len() < MAX_TEXT + 4096);

    let email = view_fixture("email_pdf_attachment");
    let mut details = email.details.clone();
    details["email"]["subject"] = serde_json::json!(hostile);
    details["email"]["decoded_subject"] = serde_json::json!(hostile);
    details["email"]["headers"] = serde_json::json!([["X-<b>", hostile]]);
    details["email"]["log_entry"]["attachment_names"] = serde_json::json!([hostile]);
    let version = i32::try_from(email.schema_version()).expect("a version");
    let html = views
        .draw("email_analysis", version, &details)
        .html
        .as_str()
        .to_owned();
    assert!(
        !html.contains("<script>") && !html.contains("X-<b>"),
        "{html}"
    );
    assert!(html.contains("X-&#60;b&#62;: &#60;script&#62;"));

    // a capture's URLs, user agents and file names are the sender's (7.5 batch 13)
    let http = view_fixture("pcap_http_http_tls");
    let mut details = http.details.clone();
    details["rows"][0]["user_agent"] = serde_json::json!(hostile);
    details["capture"]["file_name"] = serde_json::json!(hostile);
    let html = views
        .draw("pcap_http_analysis", 1, &details)
        .html
        .as_str()
        .to_owned();
    assert!(!html.contains("<script>"), "{html}");
    assert!(
        html.contains("<td>&#60;script&#62;alert(1)&#60;/script&#62;"),
        "{html}"
    );
}

/// A type with no view, or details its view can't read, is its details as JSON, as ace3's default
/// template prints them, escaped and bounded, and says why.
#[test]
fn a_result_with_no_view_is_its_details_as_json() {
    use ace_gui::analysis::MAX_JSON;
    let views = Views::builtin();
    let details = serde_json::json!({"b": "<script>x</script>", "a": "y".repeat(MAX_JSON)});
    let drawn = views.draw("site_thing", 1, &details);
    let why = drawn.fallback.expect("a fallback");
    assert!(why.contains("site_thing version 1 has no view"), "{why}");
    let html = drawn.html.as_str();
    assert!(
        html.starts_with("<pre class=\"json\">{\n    &#34;a&#34;: &#34;yyy"),
        "{}",
        &html[..80]
    );
    assert!(!html.contains("<script>"));
    assert!(html.contains("more bytes of details not shown."));
    assert!(html.len() < MAX_JSON + 1024);

    let unreadable = views.draw(
        "pcode_analysis",
        1,
        &serde_json::json!({"line_count": "many"}),
    );
    assert!(
        unreadable
            .fallback
            .expect("a fallback")
            .contains("couldn't draw this result")
    );
    assert!(
        views
            .draw("pcode_analysis", 2, &serde_json::json!({}))
            .fallback
            .is_some()
    );
    assert!(
        views
            .draw("pcode_analysis", -1, &serde_json::json!({}))
            .fallback
            .is_some()
    );
}

#[test]
fn the_views_helpers_read_bytes_as_ace3_does() {
    use ace_gui::analysis::{Glyph, bytes_text, clip, hexdump, visible};
    assert_eq!(clip("aé", 2).text, "a");
    assert_eq!(clip("aé", 2).more, 2);
    assert_eq!(clip("abc", 3).more, 0);
    assert_eq!(bytes_text(b"a\xffb\xc3\xa9"), "a\\xffbé");
    assert_eq!(
        visible(b"a b\n\x7f\x85\xe9"),
        [
            Glyph::Text("a".to_owned()),
            Glyph::Space,
            Glyph::Text("b".to_owned()),
            Glyph::Symbol("\u{240a}".to_owned()),
            Glyph::Symbol("\u{2421}".to_owned()),
            Glyph::Symbol("\\x85".to_owned()),
            Glyph::Text("é".to_owned()),
        ]
    );
    let lines = hexdump(b"PK\x03\x04rest", 0..4);
    let first: String = lines[0]
        .iter()
        .map(|s| {
            if s.marked {
                format!("<{}>", s.text)
            } else {
                s.text.clone()
            }
        })
        .collect();
    // hexdump -C's columns, padded where the line is short
    assert_eq!(
        first,
        format!(
            "00000000  <50 4b 03 04> 72 65 73 74{}  |<PK..>rest|",
            " ".repeat(25)
        )
    );
    assert_eq!(lines[1][0].text, "00000008");
}

/// A result's page: its summary in the tree links to it, and it draws the result with its type's view under
/// `alert:read`, with what the result added.
#[tokio::test]
async fn a_result_s_page_draws_it_with_its_view() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let _bob = user(&stack, "bob").await;
    let (root, selected) = splunk_alert(&stack).await;
    let alice_session = session_of(&stack, "alice").await;
    let alert = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    let start = alert
        .find(&format!("href=\"/alerts/{root}/results/"))
        .expect("a link to the result")
        + 6;
    let path = &alert[start..start + alert[start..].find('"').expect("its end")];

    let response = stack
        .get(path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-security-policy"]
            .to_str()
            .expect("text")
            .contains("style-src 'self';")
    );
    let page = response.text().await.expect("a page");
    assert!(inline_free(&page), "{page}");
    contains_all(
        &page,
        &[
            &format!("<a href=\"/alerts/{root}\">Back to Alert</a>"),
            "<h1>Proxy &#60;correlation&#62;</h1>",
            "<b class=\"type\">fqdn</b> : <span class=\"value\">www.example.com</span>",
            "<h3>Proxy correlation: (3 results)</h3>",
            "proxy_domain_lookup · splunk_api_analysis version 1",
            "<div class=\"analysis-view\">",
            "<summary>Show Query</summary>",
            "<td title=\"192.0.2.10\">192.0.2.10</td>",
            "<h2>Observables this result added</h2>",
            "<b class=\"type\">Source IP (ip)</b> : 192.0.2.10</a>",
        ],
    );
    assert!(!page.contains("has no view"));

    let read = |url: &str| {
        stack
            .get(url)
            .header("cookie", cookie(&alice_session))
            .send()
    };
    let branch_path = format!("/alerts/{root}/observables/{}", selected.0);
    let preview = read(&format!("/alerts/{root}/preview"))
        .await
        .expect("answered")
        .text()
        .await
        .expect("preview");
    assert!(preview.contains(&branch_path));
    let branch = read(&branch_path)
        .await
        .expect("answered")
        .text()
        .await
        .expect("branch");
    let selected_url = format!("{path}?observable={}", selected.0);
    assert!(branch.contains(&selected_url));
    let focused = read(&selected_url).await.expect("answered");
    assert_eq!(focused.status(), StatusCode::OK);
    let focused = focused.text().await.expect("result");
    assert!(focused.contains("Proxy correlation: (3 results)"));
    let source = r#"<b class="type">Source IP (ip)</b> : 192.0.2.10</a>"#;
    let link = focused
        .split("<a ")
        .find(|link| link.contains(source))
        .expect("source link on the focused result");
    let href = attribute(&format!(" {link}"), "href").expect("link to the added IP");
    assert!(href.starts_with(&format!("/alerts/{root}/observables/")));
    let added = read(&href).await.expect("answered");
    assert_eq!(added.status(), StatusCode::OK);
    assert!(added.text().await.expect("branch").contains("192.0.2.10"));

    // No alert:read; no such result, in this alert or at all; result on another alert;
    // non-alert root; and no session.
    let other_alert = list_alert(&stack, "Other alert", "2026-01-12T10:35:00Z", None).await;
    let chosen_id: i64 = path
        .rsplit('/')
        .next()
        .expect("result id")
        .parse()
        .expect("numeric result id");
    let unalerted_root = ace_core::tree::NewRoot {
        description: "Unalerted root".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    {
        let db = stack.test_db.db();
        let mut tx = db.begin().await.expect("begins");
        ace_core::tree::create_root(&mut tx, &unalerted_root)
            .await
            .expect("creates unalerted root");
        let obs = ace_core::tree::upsert_observable(
            &mut tx,
            unalerted_root.id,
            &ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "hidden.example"),
        )
        .await
        .expect("adds observable")
        .id;
        tx.commit().await.expect("commits");
        let secret =
            ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
                .with_summary("Secret unalerted result")
                .to_raw()
                .expect("raw");
        land(&stack, unalerted_root.id, obs, "rdap_analyzer", &secret).await;
    }
    let unalerted_result: i64 =
        sqlx::query_scalar("SELECT id FROM analysis.results WHERE root_id = $1")
            .bind(unalerted_root.id)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("unalerted result id");

    let bob_session = session_of(&stack, "bob").await;
    let refused = stack
        .get(path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!refused.text().await.expect("a page").contains("192.0.2.10"));
    for missing in [
        format!("/alerts/{root}/results/999999"),
        format!("/alerts/{root}/results/x"),
        format!("/alerts/{}/results/1", uuid::Uuid::nil()),
        format!("/alerts/{other_alert}/results/{chosen_id}"),
        format!("/alerts/{}/results/{unalerted_result}", unalerted_root.id),
    ] {
        let response = stack
            .get(&missing)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
        let body = response.text().await.expect("404 body");
        assert!(!body.contains("192.0.2.10"), "{missing}: {body}");
        assert!(
            !body.contains("Secret unalerted result"),
            "{missing}: {body}"
        );
    }
    let anonymous = stack.get(path).send().await.expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
}

/// Issue #226: opening one result in Classic or Workbench reads only that result's row and
/// visible additions without fetching unrelated results' details on the same alert, while keeping
/// the rendered view, repeated-path additions, cache controls, missing-result responses, and the
/// Triage inspector tree working.
#[tokio::test]
async fn opening_one_result_in_classic_or_workbench_reads_only_its_details() {
    let test_db = TestDb::new().await;
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:\n  workspaces:\n    default: classic\n    enabled: [classic, workbench, triage]\n    \
         trials:\n      workbench: {stage: stable}\n      triage: {stage: stable}\n",
    )
    .expect("workspace overlay");
    let workspaces = ace_gui::workspace::Workspace::configured(
        &overlay.gui.workspaces,
        ace_gui::workspace::REGISTERED,
    );
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    let service = workspaces.configure(Service::new(single_db.clone(), orchestrator));
    let gui = Gui::with_limits(service.clone(), Transport::Plain, LiveLimits::default())
        .with_workspace(workspaces);
    let (url, task) = serve_gui(&gui).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    let stack = Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    };

    let reader = user(&stack, "alice").await;
    grant_alert_read(&stack, &reader).await;
    let operator = user(&stack, "carol").await;
    grant_to(&stack, &operator, "alert", "read").await;
    grant_to(&stack, &operator, "cache", "write").await;
    let nobody = user(&stack, "bob").await;
    let _ = nobody;

    let alice_session = session_of(&stack, "alice").await;
    let carol_session = session_of(&stack, "carol").await;
    let bob_session = session_of(&stack, "bob").await;

    let pool = single_db.pool();
    let root = ace_core::tree::NewRoot {
        description: "Scoped <result> alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(pool)
        .await
        .expect("marks alerted");

    // Selected observable and chosen result (small, cached).
    let chosen_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type)
         VALUES ($1, 'fqdn', 'chosen.example.com', 'Target Domain')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("chosen observable");

    let chosen_details = serde_json::json!({
        "aliaslist": [],
        "all_resolutions": ["192.0.2.55"],
        "ip_address": "192.0.2.55",
        "mx": [],
        "resolution_count": 1,
        "status": "ok",
        "wildcard_dns": false
    });
    let chosen_result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, tags, details, cached_at)
         VALUES ($1, $2, 'dns_analyzer', 'fqdn_analysis', 1, 'DNS lookup for chosen', ARRAY['resolved'], $3, now() - interval '10 minutes')
         RETURNING id",
    )
    .bind(root.id)
    .bind(chosen_obs)
    .bind(&chosen_details)
    .fetch_one(pool)
    .await
    .expect("chosen result");

    // Additions with repeated file paths, another observable between repeats, an ignored edge,
    // and an ignored observable.
    let file_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, tags)
         VALUES ($1, 'file', repeat('a', 64), ARRAY['payload'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("file observable");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, analyzed, depth)
         VALUES ($1, $2, 'z_unselected.bin', false, 0),
                ($1, $2, 'a_analyzed.bin', true, 1)",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("file paths");

    let ip_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, tags)
         VALUES ($1, 'ip', '192.0.2.55', 'Source IP', ARRAY['external'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ip observable");

    let ignored_edge_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'ignored-edge.example')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored edge observable");

    let ignored_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, ignored)
         VALUES ($1, 'fqdn', 'ignored-obs.example', true)
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored observable");

    // Repeated path on file_obs (before and after ip_obs), plus ignored edge and ignored obs.
    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path, ignored)
         VALUES ($1, $2, $3, 'first/copy.bin', false),
                ($1, $2, $4, NULL, false),
                ($1, $2, $3, 'second/copy.bin', false),
                ($1, $2, $5, NULL, true),
                ($1, $2, $6, NULL, false)",
    )
    .bind(root.id)
    .bind(chosen_result)
    .bind(file_obs)
    .bind(ip_obs)
    .bind(ignored_edge_obs)
    .bind(ignored_obs)
    .execute(pool)
    .await
    .expect("result additions");

    // Unrelated large (TOASTed, incompressible) results: one on the same observable and 200 on
    // other observables in the same alert so `analysis.results` spans multiple heap pages and
    // stores unrelated `details` out-of-line in TOAST.
    let mut varied = String::with_capacity(8192);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..512 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        use std::fmt::Write as _;
        write!(varied, "{state:016x}").expect("writes hex");
    }
    let huge_details = serde_json::json!({ "blob": varied });
    sqlx::query(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         VALUES ($1, $2, 'sibling_heavy', 'site_heavy', 1, 'Heavy sibling', $3)",
    )
    .bind(root.id)
    .bind(chosen_obs)
    .bind(&huge_details)
    .execute(pool)
    .await
    .expect("sibling heavy result");

    sqlx::query(
        "WITH obs AS (
             INSERT INTO analysis.observables (root_id, type, value)
             SELECT $1, 'fqdn', 'unrelated-' || i || '.example'
             FROM generate_series(1, 200) AS i
             RETURNING id
         )
         INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         SELECT $1, obs.id, 'heavy_module', 'site_heavy', 1, 'Heavy unrelated', $2
         FROM obs",
    )
    .bind(root.id)
    .bind(&huge_details)
    .execute(pool)
    .await
    .expect("unrelated heavy results");

    sqlx::query(
        "ANALYZE analysis.results, analysis.observables, analysis.result_additions, analysis.files",
    )
    .execute(pool)
    .await
    .expect("analyzes tables");

    // Disable seqscan on this single pooled connection so the count reflects the index lookup the
    // query permits rather than Postgres's small-table seqscan shortcut (as root_plans.rs does).
    sqlx::query("SET enable_seqscan = off")
        .execute(pool)
        .await
        .expect("disables seqscan");

    let read_result_stats = || {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes stats");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears snapshot");
            let tuples: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads result tuple stats");
            let toast_blks: i64 = sqlx::query_scalar(
                "SELECT COALESCE(toast_blks_read, 0) + COALESCE(toast_blks_hit, 0)
                 FROM pg_statio_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads result toast stats");
            (tuples, toast_blks)
        }
    };

    let result_path = format!("/alerts/{}/results/{chosen_result}", root.id);

    // Classic: fetches only the 1 chosen result row and 0 TOAST blocks from unrelated results.
    let (tup_before, toast_before) = read_result_stats().await;
    let classic = stack
        .get(&result_path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("classic response");
    assert_eq!(classic.status(), StatusCode::OK);
    let classic_html = classic.text().await.expect("classic html");
    let (tup_after, toast_after) = read_result_stats().await;
    assert_eq!(
        tup_after - tup_before,
        1,
        "Classic result page should fetch only the chosen result row"
    );
    assert_eq!(
        toast_after - toast_before,
        0,
        "Classic result page should not touch TOASTed details of unrelated results"
    );

    // Rendered view, observable label, additions (order, full tree links, deduplication, no ignored),
    // and no inspector tree.
    assert_eq!(
        attribute(&classic_html, "data-renderer").as_deref(),
        Some("classic")
    );
    contains_all(
        &classic_html,
        &[
            "<h1>Scoped &#60;result&#62; alert</h1>",
            "<b class=\"type\">Target Domain (fqdn)</b> : <span class=\"value\">chosen.example.com</span>",
            "DNS lookup for chosen",
            "<tr><th>ip_address</th><td>192.0.2.55</td></tr>",
            &format!(
                r#"<li><a href="/alerts/{}?tree=full#o{file_obs}"><b class="type">file</b> : a_analyzed.bin</a> <span class="tag">payload</span></li>"#,
                root.id
            ),
            &format!(
                r#"<li><a href="/alerts/{}?tree=full#o{ip_obs}"><b class="type">Source IP (ip)</b> : 192.0.2.55</a> <span class="tag">external</span></li>"#,
                root.id
            ),
        ],
    );
    assert!(!classic_html.contains("id=\"alert-tree\""));
    assert!(!classic_html.contains("ignored-edge.example"));
    assert!(!classic_html.contains("ignored-obs.example"));
    assert_eq!(classic_html.matches("a_analyzed.bin").count(), 1);
    let file_pos = classic_html.find("a_analyzed.bin").expect("file addition");
    let ip_pos = classic_html.find("Source IP (ip)").expect("ip addition");
    assert!(file_pos < ip_pos, "file addition precedes ip addition");
    assert!(!classic_html.contains("Invalidate cache"));

    // Cache controls when viewer holds cache:write, plus cache_invalidated notice.
    let operator_html = stack
        .get(&format!("{result_path}?cache_invalidated=1"))
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("operator response")
        .text()
        .await
        .expect("operator html");
    contains_all(
        &operator_html,
        &[
            &format!(
                r#"action="/alerts/{}/results/{chosen_result}/invalidate-cache""#,
                root.id
            ),
            "Invalidate cache",
            "Invalidated 1 cached entry",
        ],
    );

    // Workbench: also fetches only 1 result row and 0 TOAST blocks, and renders missing result page.
    let (tup_before, toast_before) = read_result_stats().await;
    let workbench = stack
        .get(&format!("{result_path}?workspace=workbench"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("workbench response");
    assert_eq!(workbench.status(), StatusCode::OK);
    let workbench_html = workbench.text().await.expect("workbench html");
    let (tup_after, toast_after) = read_result_stats().await;
    assert_eq!(
        tup_after - tup_before,
        1,
        "Workbench result page should fetch only the chosen result row"
    );
    assert_eq!(
        toast_after - toast_before,
        0,
        "Workbench result page should not touch TOASTed details of unrelated results"
    );
    assert_eq!(
        attribute(&workbench_html, "data-renderer").as_deref(),
        Some("workbench")
    );
    contains_all(
        &workbench_html,
        &["DNS lookup for chosen", "a_analyzed.bin"],
    );
    assert!(!workbench_html.contains("id=\"alert-tree\""));

    let workbench_missing = stack
        .get(&format!(
            "/alerts/{}/results/999999?workspace=workbench",
            root.id
        ))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("workbench missing");
    assert_eq!(workbench_missing.status(), StatusCode::NOT_FOUND);
    assert!(
        workbench_missing
            .text()
            .await
            .expect("missing html")
            .contains("result is no longer available")
    );

    // Triage keeps the inspector tree next to the result without reading TOASTed details of
    // unrelated results.
    let (_tup_before, toast_before) = read_result_stats().await;
    let triage = stack
        .get(&format!("{result_path}?workspace=triage"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("triage response");
    assert_eq!(triage.status(), StatusCode::OK);
    let triage_html = triage.text().await.expect("triage html");
    let (_tup_after, toast_after) = read_result_stats().await;
    assert_eq!(
        toast_after - toast_before,
        0,
        "Triage result page should not touch TOASTed details of unrelated results"
    );
    assert_eq!(
        attribute(&triage_html, "data-renderer").as_deref(),
        Some("triage")
    );
    contains_all(
        &triage_html,
        &[
            "id=\"alert-tree\"",
            "DNS lookup for chosen",
            "a_analyzed.bin",
        ],
    );

    // Compare visible additions (link targets, order, labels, tags, deduplication) between the
    // scoped result page and the full-tree ResultPage::new on the same alert (and confirm the
    // TOAST instrumentation above catches full-tree reads).
    let (tree_tup_before, tree_toast_before) = read_result_stats().await;
    let tree = stack
        .service
        .alert_tree(&reader, root.id)
        .await
        .expect("reads full tree");
    let (tree_tup_after, tree_toast_after) = read_result_stats().await;
    assert_eq!(tree_tup_after - tree_tup_before, 202);
    assert!(
        tree_toast_after - tree_toast_before > 0,
        "full-tree alert_tree read should read unrelated TOASTed details"
    );
    let from_tree = ace_gui::alert::ResultPage::new(
        Layout::new(
            "n0nce",
            Theme::Light,
            Some("alice".to_owned()),
            &result_path,
        ),
        &tree,
        chosen_result,
        &Views::builtin(),
    )
    .expect("tree result page");
    let expected_visible: Vec<_> = from_tree
        .added
        .into_iter()
        .filter(|a| a.anchor != format!("o{ignored_obs}"))
        .collect();
    let from_scoped = ace_gui::alert::ResultPage::from_result(
        Layout::new(
            "n0nce",
            Theme::Light,
            Some("alice".to_owned()),
            &result_path,
        ),
        &stack
            .service
            .alert_result(&reader, root.id, chosen_result)
            .await
            .expect("reads scoped result"),
        &Views::builtin(),
    );
    assert_eq!(from_scoped.added, expected_visible);
    assert_eq!(from_scoped.observable_label, from_tree.observable_label);
    assert_eq!(from_scoped.observable_value, from_tree.observable_value);
    assert_eq!(from_scoped.alert_title, from_tree.alert_title);

    // Denied access still returns 403.
    let denied = stack
        .get(&result_path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("denied response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

/// Issue #240: opening an observable-scoped result URL (`?observable=N`) in Classic or Workbench
/// reads only the selected result row and its visible additions without touching sibling TOASTed
/// results, rejects mismatched `?observable=` values with 404, rewrites addition links to the
/// observable branch path, preserves `focused_observable` on the cache-invalidation form, and
/// keeps Triage on `Service::alert_branch`.
#[tokio::test]
async fn observable_scoped_result_page_without_tree_reads_only_selected_result() {
    let test_db = TestDb::new().await;
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:\n  workspaces:\n    default: classic\n    enabled: [classic, workbench, triage]\n    \
         trials:\n      workbench: {stage: stable}\n      triage: {stage: stable}\n",
    )
    .expect("workspace overlay");
    let workspaces = ace_gui::workspace::Workspace::configured(
        &overlay.gui.workspaces,
        ace_gui::workspace::REGISTERED,
    );
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    let service = workspaces.configure(Service::new(single_db.clone(), orchestrator));
    let gui = Gui::with_limits(service.clone(), Transport::Plain, LiveLimits::default())
        .with_workspace(workspaces);
    let (url, task) = serve_gui(&gui).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    let stack = Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    };

    let reader = user(&stack, "alice").await;
    grant_alert_read(&stack, &reader).await;
    let operator = user(&stack, "carol").await;
    grant_to(&stack, &operator, "alert", "read").await;
    grant_to(&stack, &operator, "cache", "write").await;
    let _nobody = user(&stack, "bob").await;

    let alice_session = session_of(&stack, "alice").await;
    let carol_session = session_of(&stack, "carol").await;
    let bob_session = session_of(&stack, "bob").await;

    let pool = single_db.pool();
    let root = ace_core::tree::NewRoot {
        description: "Observable-scoped <result> alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(pool)
        .await
        .expect("marks alerted");

    let chosen_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type)
         VALUES ($1, 'fqdn', 'chosen.example.com', 'Target Domain')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("chosen observable");

    let chosen_details = serde_json::json!({
        "aliaslist": [],
        "all_resolutions": ["192.0.2.55"],
        "ip_address": "192.0.2.55",
        "mx": [],
        "resolution_count": 1,
        "status": "ok",
        "wildcard_dns": false
    });
    let chosen_result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, tags, details, cached_at)
         VALUES ($1, $2, 'dns_analyzer', 'fqdn_analysis', 1, 'DNS lookup for chosen', ARRAY['resolved'], $3, now() - interval '10 minutes')
         RETURNING id",
    )
    .bind(root.id)
    .bind(chosen_obs)
    .bind(&chosen_details)
    .fetch_one(pool)
    .await
    .expect("chosen result");

    let file_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, tags)
         VALUES ($1, 'file', repeat('a', 64), ARRAY['payload'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("file observable");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, analyzed, depth)
         VALUES ($1, $2, 'z_unselected.bin', false, 0),
                ($1, $2, 'a_analyzed.bin', true, 1)",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("file paths");

    let ip_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, tags)
         VALUES ($1, 'ip', '192.0.2.55', 'Source IP', ARRAY['external'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ip observable");

    let ignored_edge_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'ignored-edge.example')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored edge observable");

    let ignored_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, ignored)
         VALUES ($1, 'fqdn', 'ignored-obs.example', true)
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored observable");

    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path, ignored)
         VALUES ($1, $2, $3, 'first/copy.bin', false),
                ($1, $2, $4, NULL, false),
                ($1, $2, $3, 'second/copy.bin', false),
                ($1, $2, $5, NULL, true),
                ($1, $2, $6, NULL, false)",
    )
    .bind(root.id)
    .bind(chosen_result)
    .bind(file_obs)
    .bind(ip_obs)
    .bind(ignored_edge_obs)
    .bind(ignored_obs)
    .execute(pool)
    .await
    .expect("result additions");

    // Sibling TOASTed incompressible results on the same observable so `alert_branch` reads extra
    // result tuples and touches TOAST blocks when loading the observable's results.
    let mut varied = String::with_capacity(8192);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..512 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        use std::fmt::Write as _;
        write!(varied, "{state:016x}").expect("writes hex");
    }
    let huge_details = serde_json::json!({ "blob": varied });
    for i in 1..=3 {
        sqlx::query(
            "INSERT INTO analysis.results
                 (root_id, observable_id, module, analysis_type, schema_version, summary, details)
             VALUES ($1, $2, $3, 'site_heavy', 1, $4, $5)",
        )
        .bind(root.id)
        .bind(chosen_obs)
        .bind(format!("sibling_heavy_{i}"))
        .bind(format!("Heavy sibling {i}"))
        .bind(&huge_details)
        .execute(pool)
        .await
        .expect("sibling heavy result");
    }

    sqlx::query(
        "ANALYZE analysis.results, analysis.observables, analysis.result_additions, analysis.files",
    )
    .execute(pool)
    .await
    .expect("analyzes tables");

    // Disable seqscan on this single pooled connection so the count reflects the index lookup the
    // query permits rather than Postgres's small-table seqscan shortcut.
    sqlx::query("SET enable_seqscan = off")
        .execute(pool)
        .await
        .expect("disables seqscan");

    let read_result_stats = || {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes stats");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears snapshot");
            let tuples: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads result tuple stats");
            let toast_blks: i64 = sqlx::query_scalar(
                "SELECT COALESCE(toast_blks_read, 0) + COALESCE(toast_blks_hit, 0)
                 FROM pg_statio_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads result toast stats");
            (tuples, toast_blks)
        }
    };

    let scoped_path = format!(
        "/alerts/{}/results/{chosen_result}?observable={chosen_obs}",
        root.id
    );
    let expected_file_link = format!(
        r#"<li><a href="/alerts/{}/observables/{file_obs}#o{file_obs}"><b class="type">file</b> : a_analyzed.bin</a> <span class="tag">payload</span></li>"#,
        root.id
    );
    let expected_ip_link = format!(
        r#"<li><a href="/alerts/{}/observables/{ip_obs}#o{ip_obs}"><b class="type">Source IP (ip)</b> : 192.0.2.55</a> <span class="tag">external</span></li>"#,
        root.id
    );
    let expected_hidden_obs =
        format!(r#"<input type="hidden" name="observable" value="{chosen_obs}">"#);

    // Classic with ?observable=N: 1 result tuple, 0 TOAST blocks, branch addition links, no tree.
    let (tup_before, toast_before) = read_result_stats().await;
    let classic = stack
        .get(&scoped_path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("classic scoped response");
    assert_eq!(classic.status(), StatusCode::OK);
    let classic_html = classic.text().await.expect("classic html");
    let (tup_after, toast_after) = read_result_stats().await;
    assert_eq!(
        tup_after - tup_before,
        1,
        "Classic ?observable=N result page should fetch only the chosen result row"
    );
    assert_eq!(
        toast_after - toast_before,
        0,
        "Classic ?observable=N result page should not touch TOASTed sibling results"
    );
    assert_eq!(
        attribute(&classic_html, "data-renderer").as_deref(),
        Some("classic")
    );
    contains_all(
        &classic_html,
        &[
            "<h1>Observable-scoped &#60;result&#62; alert</h1>",
            "<b class=\"type\">Target Domain (fqdn)</b> : <span class=\"value\">chosen.example.com</span>",
            "DNS lookup for chosen",
            "<tr><th>ip_address</th><td>192.0.2.55</td></tr>",
            &expected_file_link,
            &expected_ip_link,
        ],
    );
    assert!(!classic_html.contains("id=\"alert-tree\""));
    assert!(!classic_html.contains("?tree=full#o"));
    assert!(!classic_html.contains("ignored-edge.example"));
    assert!(!classic_html.contains("ignored-obs.example"));
    assert_eq!(classic_html.matches("a_analyzed.bin").count(), 1);
    let file_pos = classic_html.find("a_analyzed.bin").expect("file addition");
    let ip_pos = classic_html.find("Source IP (ip)").expect("ip addition");
    assert!(file_pos < ip_pos, "file addition precedes ip addition");

    // Cache-invalidation form preserves focused_observable in Classic and Workbench.
    for suffix in [
        "&cache_invalidated=1",
        "&workspace=workbench&cache_invalidated=1",
    ] {
        let operator_html = stack
            .get(&format!("{scoped_path}{suffix}"))
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("operator response")
            .text()
            .await
            .expect("operator html");
        contains_all(
            &operator_html,
            &[
                &format!(
                    r#"action="/alerts/{}/results/{chosen_result}/invalidate-cache""#,
                    root.id
                ),
                &expected_hidden_obs,
                "Invalidate cache",
                "Invalidated 1 cached entry",
            ],
        );
    }

    // Workbench with ?observable=N: 1 result tuple, 0 TOAST blocks, branch addition links, no tree.
    let (tup_before, toast_before) = read_result_stats().await;
    let workbench = stack
        .get(&format!("{scoped_path}&workspace=workbench"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("workbench scoped response");
    assert_eq!(workbench.status(), StatusCode::OK);
    let workbench_html = workbench.text().await.expect("workbench html");
    let (tup_after, toast_after) = read_result_stats().await;
    assert_eq!(
        tup_after - tup_before,
        1,
        "Workbench ?observable=N result page should fetch only the chosen result row"
    );
    assert_eq!(
        toast_after - toast_before,
        0,
        "Workbench ?observable=N result page should not touch TOASTed sibling results"
    );
    assert_eq!(
        attribute(&workbench_html, "data-renderer").as_deref(),
        Some("workbench")
    );
    contains_all(
        &workbench_html,
        &[
            "DNS lookup for chosen",
            &expected_file_link,
            &expected_ip_link,
        ],
    );
    assert!(!workbench_html.contains("id=\"alert-tree\""));
    assert!(!workbench_html.contains("?tree=full#o"));

    // Mismatched, missing, or unparseable ?observable= and missing results return 404 without
    // leaking result details in both Classic and Workbench.
    for (url, expect_missing_page) in [
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable={file_obs}",
                root.id
            ),
            false,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable={file_obs}&workspace=workbench",
                root.id
            ),
            true,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable=999999",
                root.id
            ),
            false,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable=999999&workspace=workbench",
                root.id
            ),
            true,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable=nope",
                root.id
            ),
            false,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable=nope&workspace=workbench",
                root.id
            ),
            true,
        ),
        (
            format!("/alerts/{}/results/999999?observable={chosen_obs}", root.id),
            false,
        ),
        (
            format!(
                "/alerts/{}/results/999999?observable={chosen_obs}&workspace=workbench",
                root.id
            ),
            true,
        ),
        (
            format!(
                "/alerts/{}/results/{chosen_result}?observable={file_obs}&workspace=triage",
                root.id
            ),
            true,
        ),
    ] {
        let resp = stack
            .get(&url)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("missing response");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{url}");
        let body = resp.text().await.expect("404 body");
        assert!(!body.contains("DNS lookup for chosen"), "{url}: {body}");
        assert!(!body.contains("192.0.2.55"), "{url}: {body}");
        if expect_missing_page {
            assert!(
                body.contains("result is no longer available"),
                "{url}: {body}"
            );
        }
    }

    // Triage keeps Service::alert_branch and the inspector tree (reading all 4 results on the
    // observable and their TOASTed details, confirming the instrumentation catches sibling reads).
    let (tup_before, toast_before) = read_result_stats().await;
    let triage = stack
        .get(&format!("{scoped_path}&workspace=triage"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("triage scoped response");
    assert_eq!(triage.status(), StatusCode::OK);
    let triage_html = triage.text().await.expect("triage html");
    let (tup_after, toast_after) = read_result_stats().await;
    assert_eq!(tup_after - tup_before, 4);
    assert!(
        toast_after - toast_before > 0,
        "Triage ?observable=N should read sibling TOASTed results via alert_branch"
    );
    assert_eq!(
        attribute(&triage_html, "data-renderer").as_deref(),
        Some("triage")
    );
    contains_all(
        &triage_html,
        &[
            "id=\"alert-tree\"",
            "DNS lookup for chosen",
            "Heavy sibling 1",
            &scoped_path,
            &expected_file_link,
            &expected_ip_link,
        ],
    );

    // Denied access returns 403 for both matching and mismatched ?observable= values.
    for path in [
        scoped_path.clone(),
        format!(
            "/alerts/{}/results/{chosen_result}?observable={file_obs}",
            root.id
        ),
    ] {
        let denied = stack
            .get(&path)
            .header("cookie", cookie(&bob_session))
            .send()
            .await
            .expect("denied response");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

/// PLAN.md 7.4's three views draw hostile text escaped: the user's attributes and groups, the
/// newly registered domain's fields, and the clicker's clicks, with a link that isn't HTTPS left out.
/// A failed lookup or search is the result's error, which the result's page draws, escaped
/// (`a_failed_analysis_has_a_badge_its_reason_and_its_place_under_the_observable`).
#[test]
fn the_network_pool_s_new_views_escape_what_a_module_wrote() {
    let views = Views::builtin();
    let hostile = "<script>alert(1)</script>\"'&";
    let draw = |name: &str, details: serde_json::Value| {
        let html = views.draw(name, 1, &details);
        assert_eq!(html.fallback, None, "{name}");
        let html = html.html.as_str().to_owned();
        assert!(!html.contains("<script>"), "{name}: {html}");
        assert!(inline_free(&html), "{name}: {html}");
        html
    };
    let user = draw(
        "user_analysis",
        serde_json::json!({"ldap": {
            "displayName": hostile, "mail": format!("x@example.com\" data-x=\"{hostile}"),
            "entitlements": [{"group": format!("CN={hostile},OU=a,DC=b"), "privileged": false}],
        }, "manager_ldap": null}),
    );
    assert!(
        user.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "{user}"
    );
    assert!(!user.contains("\" data-x=\""), "{user}");
    let nrd = draw(
        "nrd_analysis",
        serde_json::json!({"is_nrd": true, "matched_at": null, "datetime_created": null,
            "age_created_in_days": null, "lookup_protocol": hostile}),
    );
    assert!(nrd.contains("&#60;script&#62;"), "{nrd}");
    let clicker = draw(
        "splunk_clicker_detection_analysis",
        serde_json::json!({"query": null, "query_results": null,
            "question": hostile, "query_summary": null, "query_start": null,
            "gui_link": "javascript:alert(1)", "gui_link_label": hostile,
            "search_id": null, "dispatch_state": null, "start_time": null,
            "running_start_time": null, "end_time": null, "clicker_plan": [], "clicker_index": 0,
            "clicker_source": "splunk", "matched_url_count": 1,
            "clicker_events": [{"source": hostile, "portal_url": null, "timestamp": hostile,
                "user": [hostile, "b"], "action_type": null, "url": hostile,
                "searched_value": hostile, "network_message_id": null}]}),
    );
    assert!(!clicker.contains("href=\"javascript:"), "{clicker}");
    assert!(clicker.contains("<td>&#60;script&#62;"), "{clicker}");
}

/// PLAN.md 7.5 batch 8: a lure URL, its anchor's text and the reasons built from them come from the
/// email's sender, so they're escaped, the bold of a highlight around the escaped text.
#[test]
fn the_lure_view_escapes_what_the_email_wrote() {
    let views = Views::builtin();
    let hostile = "<script>alert(1)</script>";
    let candidate = serde_json::json!({
        "url": format!("https://x.example/{hostile}"),
        "score": 45,
        "sources": ["body"],
        "anchor_text": hostile,
        "carries": [],
        "reasons": ["found in the email body", format!("clickable link with text '{hostile}'")],
        "highlights": [[], [hostile]],
    });
    let html = drawn(
        &views,
        &serde_json::from_value(serde_json::json!({
            "analysis_type": "lure_url_analysis", "schema_version": 1,
            "details": {"primary": candidate, "candidates": [candidate], "has_inner_email": true, "subject": hostile},
        }))
        .expect("a result"),
    );
    assert!(!html.contains("<script>"), "{html}");
    assert!(
        html.contains(
            "clickable link with text &#39;<b>&#60;script&#62;alert(1)&#60;/script&#62;</b>&#39;"
        ),
        "{html}"
    );
    assert!(html.contains("this email carries another"));
    assert!(
        !html.contains("other candidate"),
        "the primary is the only candidate"
    );
}

/// Issue #239: opening a result page in Triage (`?workspace=triage` without `?observable=`) renders
/// the exact same inspector tree and HTML as `Service::alert_tree` (including files, `file_type`,
/// failed tasks, detections, pivot links, `added_by`, and additions) without reading unrelated
/// TOASTed `details`, `relationships`, or `alert_comments`, and enforces `alert:read` 403,
/// non-alert root 404, and cross-alert result ID 404.
#[tokio::test]
async fn triage_result_page_matches_alert_tree_without_reading_unrelated_toast_details() {
    let test_db = TestDb::new().await;
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let overlay = ace_sdk::Overlay::from_yaml(
        "gui:\n  workspaces:\n    default: classic\n    enabled: [classic, workbench, triage]\n    \
         trials:\n      workbench: {stage: stable}\n      triage: {stage: stable}\n",
    )
    .expect("workspace overlay");
    let workspaces = ace_gui::workspace::Workspace::configured(
        &overlay.gui.workspaces,
        ace_gui::workspace::REGISTERED,
    );
    let orchestrator = Orchestrator::new(Catalog::new(vec![]), Modes::ace3());
    let service = workspaces.configure(Service::new(single_db.clone(), orchestrator));
    let gui = Gui::with_limits(service.clone(), Transport::Plain, LiveLimits::default())
        .with_workspace(workspaces);
    let (url, task) = serve_gui(&gui).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client");
    let stack = Stack {
        test_db,
        service,
        gui,
        url,
        http,
        task,
    };

    let reader = user(&stack, "alice").await;
    grant_alert_read(&stack, &reader).await;
    let _nobody = user(&stack, "bob").await;
    let alice_session = session_of(&stack, "alice").await;
    let bob_session = session_of(&stack, "bob").await;

    let pool = single_db.pool();
    let make_root = |description: &str, alerted: bool| {
        let single_db = single_db.clone();
        let description = description.to_owned();
        async move {
            let root = ace_core::tree::NewRoot {
                description,
                ..ace_core::tree::NewRoot::new("correlation")
            };
            let mut tx = single_db.begin().await.expect("begins");
            ace_core::tree::create_root(&mut tx, &root)
                .await
                .expect("creates root");
            tx.commit().await.expect("commits");
            if alerted {
                sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
                    .bind(root.id)
                    .execute(single_db.pool())
                    .await
                    .expect("marks alerted");
            }
            root.id
        }
    };

    let alert_id = make_root("Triage <inspector> alert", true).await;
    let other_alert_id = make_root("Other alert", true).await;
    let unalerted_id = make_root("Unalerted root", false).await;

    let file_hash = "d".repeat(64);
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::type_step::store_facts(
        &mut tx,
        &file_hash,
        &ace_results::types::file_type::TypeFacts {
            description: "Zip archive data".to_owned(),
            mime: "application/zip".to_owned(),
            is_zip_file: true,
            ..Default::default()
        },
    )
    .await
    .expect("stores file type");
    tx.commit().await.expect("commits");

    let root_created_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT created_at FROM analysis.roots WHERE id = $1")
            .bind(alert_id)
            .fetch_one(pool)
            .await
            .expect("root created_at");

    let file_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables
             (root_id, type, value, time, tags, display_type, display_value, created_at)
         VALUES ($1, 'file', $2, now(), ARRAY['archive'], 'Payload', 'dropper', $3)
         RETURNING id",
    )
    .bind(alert_id)
    .bind(&file_hash)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("file obs");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, role, analyzed, depth)
         VALUES ($1, $2, 'z_copy.zip', 'copy', false, 0),
                ($1, $2, 'a_payload.zip', 'email_attachment', true, 1)",
    )
    .bind(alert_id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("files");

    let added_by = serde_json::json!({"kind": "user", "id": "u-1", "name": "Analyst Ada"});
    let manual_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables
             (root_id, type, value, tags, added_by, created_at)
         VALUES ($1, 'fqdn', 'manual.example.com', ARRAY['c2'], $2, $3 + interval '5 seconds')
         RETURNING id",
    )
    .bind(alert_id)
    .bind(&added_by)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("manual obs");

    let chosen_details = serde_json::json!({
        "aliaslist": [],
        "all_resolutions": ["192.0.2.99"],
        "ip_address": "192.0.2.99",
        "mx": [],
        "resolution_count": 1,
        "status": "ok",
        "wildcard_dns": false
    });
    let pivot_links = serde_json::json!([
        {"url": "https://pivot.example/dns", "text": "Pivot DNS"}
    ]);
    let chosen_result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, tags,
              details, cached_at, pivot_links)
         VALUES ($1, $2, 'dns_analyzer', 'fqdn_analysis', 1, 'DNS lookup for manual',
                 ARRAY['resolved'], $3, now() - interval '5 minutes', $4)
         RETURNING id",
    )
    .bind(alert_id)
    .bind(manual_obs)
    .bind(&chosen_details)
    .bind(&pivot_links)
    .fetch_one(pool)
    .await
    .expect("chosen result");

    // Failed task on file_obs (no result row), detection on manual_obs, root detection, addition,
    // relationship, alert comment, and origin.
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, error)
         VALUES ($1, $2, 'archive_unpacker', 'failed', 1, 'corrupt zip header')",
    )
    .bind(alert_id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("failed task");
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, result_id, description)
         VALUES ($1, $2, $3, 'known c2 domain'),
                ($1, NULL, NULL, 'root-level rule')",
    )
    .bind(alert_id)
    .bind(manual_obs)
    .bind(chosen_result)
    .execute(pool)
    .await
    .expect("detections");

    let child_ip: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, tags, created_at)
         VALUES ($1, 'ip', '192.0.2.99', 'Resolved IP', ARRAY['external'], $2 + interval '10 seconds')
         RETURNING id",
    )
    .bind(alert_id)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("child ip");
    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id, ignored)
         VALUES ($1, $2, $3, false)",
    )
    .bind(alert_id)
    .bind(chosen_result)
    .bind(child_ip)
    .execute(pool)
    .await
    .expect("addition");
    sqlx::query(
        "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type, target_value)
         VALUES ($1, $2, 'resolves_to', 'ip', '192.0.2.99')",
    )
    .bind(alert_id)
    .bind(manual_obs)
    .execute(pool)
    .await
    .expect("relationship");
    sqlx::query(
        "INSERT INTO analysis.alert_comments (root_id, author_id, created_by, comment)
         VALUES ($1, NULL, '{\"kind\": \"internal\", \"id\": \"scheduler\"}'::jsonb, 'triage note')",
    )
    .bind(alert_id)
    .execute(pool)
    .await
    .expect("comment");
    sqlx::query(
        "UPDATE analysis.roots
         SET origin = '{\"alert_type\": \"mailbox\", \"details\": {\"x\": 1}}'::jsonb
         WHERE id = $1",
    )
    .bind(alert_id)
    .execute(pool)
    .await
    .expect("origin");

    // 200 unrelated TOASTed incompressible JSONB results.
    let mut varied = String::with_capacity(8192);
    let mut state: u64 = 0x7f4a_7c15_9e37_79b9;
    for _ in 0..512 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        use std::fmt::Write as _;
        write!(varied, "{state:016x}").expect("writes hex");
    }
    let huge_details = serde_json::json!({ "blob": varied });
    sqlx::query(
        "WITH obs AS (
             INSERT INTO analysis.observables (root_id, type, value, created_at)
             SELECT $1, 'fqdn', 'toast-' || i || '.example', $2 + interval '20 seconds'
             FROM generate_series(1, 200) AS i
             RETURNING id
         )
         INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         SELECT $1, obs.id, 'heavy_module', 'site_heavy', 1, 'Heavy unrelated', $3
         FROM obs",
    )
    .bind(alert_id)
    .bind(root_created_at)
    .bind(&huge_details)
    .execute(pool)
    .await
    .expect("unrelated results");

    // Results in other_alert_id and unalerted_id for cross-alert and non-alert 404 checks.
    let insert_other_result = |root_id: uuid::Uuid, value: &'static str| async move {
        let obs: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value)
             VALUES ($1, 'fqdn', $2) RETURNING id",
        )
        .bind(root_id)
        .bind(value)
        .fetch_one(pool)
        .await
        .expect("other obs");
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO analysis.results
                 (root_id, observable_id, module, analysis_type, schema_version, details)
             VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{}'::jsonb)
             RETURNING id",
        )
        .bind(root_id)
        .bind(obs)
        .fetch_one(pool)
        .await
        .expect("other result")
    };
    let other_alert_result = insert_other_result(other_alert_id, "other.example").await;
    let unalerted_result = insert_other_result(unalerted_id, "unalerted.example").await;

    sqlx::query(
        "ANALYZE analysis.results, analysis.observables, analysis.result_additions,
                 analysis.files, analysis.relationships, analysis.alert_comments",
    )
    .execute(pool)
    .await
    .expect("analyzes");

    // Compare inspection_tree and rendered HTML from alert_result_tree against alert_tree.
    let result_path = format!("/alerts/{alert_id}/results/{chosen_result}");
    let triage_layout = || {
        let mut layout = Layout::new(
            "n0nce",
            Theme::Light,
            Some("alice".to_owned()),
            &result_path,
        );
        layout.renderer = Some(
            ace_gui::workspace::REGISTERED
                .iter()
                .find(|w| w.id == "triage")
                .expect("triage workspace")
                .investigation()
                .0,
        );
        layout
    };
    let full_tree = stack
        .service
        .alert_tree(&reader, alert_id)
        .await
        .expect("reads full tree");
    let scoped_tree = stack
        .service
        .alert_result_tree(&reader, alert_id, chosen_result)
        .await
        .expect("reads scoped result tree");
    let from_full = ace_gui::alert::ResultPage::new(
        triage_layout(),
        &full_tree,
        chosen_result,
        &Views::builtin(),
    )
    .expect("full ResultPage");
    let from_scoped = ace_gui::alert::ResultPage::from_result_tree(
        triage_layout(),
        &scoped_tree,
        chosen_result,
        &Views::builtin(),
    )
    .expect("scoped ResultPage");
    assert_eq!(from_scoped.inspector_tree, from_full.inspector_tree);
    assert_eq!(
        from_scoped.render().expect("renders scoped"),
        from_full.render().expect("renders full")
    );

    // Measure Postgres stats for the live HTTP Triage request.
    let read_stats = || {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears");
            let toast: i64 = sqlx::query_scalar(
                "SELECT COALESCE(toast_blks_read, 0) + COALESCE(toast_blks_hit, 0)
                 FROM pg_statio_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads toast");
            let rel_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'relationships'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads rel scans");
            let comment_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'alert_comments'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads comment scans");
            (toast, rel_scans, comment_scans)
        }
    };

    let (b0, r0, c0) = read_stats().await;
    let triage = stack
        .get(&format!("{result_path}?workspace=triage"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("triage response");
    assert_eq!(triage.status(), StatusCode::OK);
    let triage_html = triage.text().await.expect("triage html");
    let (b1, r1, c1) = read_stats().await;
    assert_eq!(
        b1 - b0,
        0,
        "Triage result page should not touch TOASTed details of unrelated results"
    );
    assert_eq!(r1 - r0, 0, "Triage result page should skip relationships");
    assert_eq!(c1 - c0, 0, "Triage result page should skip alert_comments");
    assert_eq!(
        attribute(&triage_html, "data-renderer").as_deref(),
        Some("triage")
    );
    contains_all(
        &triage_html,
        &[
            "id=\"alert-tree\"",
            "Zip archive data",
            "application/zip",
            "email_attachment",
            "dropper (a_payload.zip)",
            "archive_unpacker",
            "corrupt zip header",
            "known c2 domain",
            "https://pivot.example/dns",
            "Pivot DNS",
            "added by Analyst Ada",
            "DNS lookup for manual",
            "<tr><th>ip_address</th><td>192.0.2.99</td></tr>",
            "Resolved IP (ip)",
        ],
    );

    // Access control: actor without alert:read gets 403 Forbidden (on real alert and non-alert).
    for path in [
        format!("{result_path}?workspace=triage"),
        format!("/alerts/{unalerted_id}/results/{unalerted_result}?workspace=triage"),
    ] {
        let denied = stack
            .get(&path)
            .header("cookie", cookie(&bob_session))
            .send()
            .await
            .expect("denied response");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");
    }

    // 404 Not Found (with Triage missing-result page) for non-alert root, cross-alert result ID,
    // and nonexistent result ID.
    for (label, path) in [
        (
            "non-alert root",
            format!("/alerts/{unalerted_id}/results/{unalerted_result}?workspace=triage"),
        ),
        (
            "cross-alert result",
            format!("/alerts/{alert_id}/results/{other_alert_result}?workspace=triage"),
        ),
        (
            "missing result",
            format!("/alerts/{alert_id}/results/999999?workspace=triage"),
        ),
    ] {
        let missing = stack
            .get(&path)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("missing response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{label}");
        let body = missing.text().await.expect("missing html");
        assert!(
            body.contains("result is no longer available"),
            "{label}: expected missing-result body"
        );
    }
}
