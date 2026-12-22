"""How to fix a finding, in one place for the console and the HTML report."""


def remediation(vulnerability_type: str, context: str) -> str:
    if vulnerability_type.startswith(("stored", "graphql_stored")):
        return (
            "Encode the value for its context when rendering it. If it must hold "
            "HTML, pass it through a sanitizer such as DOMPurify first."
        )
    if vulnerability_type == "dom":
        return (
            "Write the value with textContent instead of innerHTML, or sanitize "
            "it with DOMPurify first."
        )
    if vulnerability_type == "header_reflected":
        return "Do not echo request headers into HTML, or HTML-encode them."
    if vulnerability_type in ("json_body", "graphql"):
        return (
            "Encode the value where the page renders it, and serve the API as "
            "application/json."
        )
    if vulnerability_type == "file_upload_xss":
        return (
            "Serve uploads from a separate domain with Content-Disposition: "
            "attachment, and reject SVG and HTML files."
        )
    if vulnerability_type == "open_redirect_xss":
        return "Only redirect to URLs on an allowlist, and refuse javascript: URLs."
    if context.startswith("js"):
        return (
            "Do not put user data in inline scripts. If you must, JSON-encode it "
            "and escape < as \\u003c."
        )
    if context == "html_attr_href":
        return "Accept only http and https URLs here, then HTML-encode the value."
    if context.startswith("html_attr"):
        return "HTML-encode the value, quotes included, and keep the attribute quoted."
    return "HTML-encode the value before writing it into the page."
