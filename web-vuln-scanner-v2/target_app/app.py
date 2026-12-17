import sqlite3
from flask import Flask, request, render_template, make_response, redirect, url_for
from db_init import DB_PATH, init_target_db

app = Flask(__name__)
APP_STATE = {"secure": False}
init_target_db()


def apply_security_headers(response):
    if APP_STATE["secure"]:
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def escape_xss(text):
    if not APP_STATE["secure"]:
        return text
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


@app.route("/toggle-mode")
def toggle_mode():
    APP_STATE["secure"] = not APP_STATE["secure"]
    return redirect(url_for("home"))


@app.route("/", methods=["GET"])
def home():
    keyword = request.args.get("keyword", "")
    error_msg = ""
    products = []

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        if APP_STATE["secure"]:
            cursor.execute("SELECT id, product_name, price FROM products WHERE product_name LIKE ?", ("%" + keyword + "%",))
        else:
            cursor.execute(f"SELECT id, product_name, price FROM products WHERE product_name LIKE '%{keyword}%'")
        products = cursor.fetchall()
    except sqlite3.Error as e:
        error_msg = f"SQLite Error: {str(e)}"
    finally:
        conn.close()

    search_section = ""
    if keyword:
        search_section = f"<p>Search results for keyword: <strong>{escape_xss(keyword)}</strong></p>"
    if error_msg:
        search_section += f"<div class='alert-err'>{error_msg}</div>"

    rows = ""
    for item in products:
        rows += f"<tr><td>{item[0]}</td><td><a href='/product?id={item[0]}'>{item[1]}</a></td><td>${item[2]:,}</td></tr>"

    content = f"""
        <h2>Product Catalog (Error-based SQLi & Reflected XSS Testbed)</h2>
        <form method="GET" action="/">
            <input type="text" name="keyword" placeholder="Search product name...">
            <button type="submit">Search</button>
        </form>
        {search_section}
        <table>
            <tr><th>ID</th><th>Product Name</th><th>Price (USD)</th></tr>
            {rows}
        </table>
    """
    html_page = render_template("layout.html", secure=APP_STATE["secure"], main_content=content)
    return apply_security_headers(make_response(html_page))


@app.route("/product", methods=["GET"])
def product_detail():
    product_id = request.args.get("id", "1")
    error_msg = ""
    product = None

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        if APP_STATE["secure"]:
            cursor.execute("SELECT id, product_name, price, description FROM products WHERE id = ?", (product_id,))
        else:
            cursor.execute(f"SELECT id, product_name, price, description FROM products WHERE id = {product_id}")
        product = cursor.fetchone()
    except sqlite3.Error as e:
        error_msg = f"SQLite Syntax Error: {str(e)}"
    finally:
        conn.close()

    if error_msg:
        content = f"<h2>Product Details</h2><div class='alert-err'>{error_msg}</div>"
    elif product:
        content = f"""
            <h2>{product[1]}</h2>
            <p><strong>Product ID:</strong> #{product[0]}</p>
            <p><strong>Price:</strong> ${product[2]:,}</p>
            <p><strong>Description:</strong> {product[3]}</p>
            <a href="/">&larr; Back to Catalog</a>
        """
    else:
        content = "<h2>Product not found!</h2><a href='/'>&larr; Back to Catalog</a>"

    html_page = render_template("layout.html", secure=APP_STATE["secure"], main_content=content)
    return apply_security_headers(make_response(html_page))


@app.route("/blind-check", methods=["GET"])
def blind_check():
    """Endpoint suppressing SQL error messages to demonstrate Boolean-based Blind SQLi."""
    item_id = request.args.get("item", "1")
    product = None

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        if APP_STATE["secure"]:
            cursor.execute("SELECT product_name, price FROM products WHERE id = ?", (item_id,))
        else:
            cursor.execute(f"SELECT product_name, price FROM products WHERE id = {item_id}")
        product = cursor.fetchone()
    except sqlite3.Error:
        # Suppress SQL error output intentionally
        product = None
    finally:
        conn.close()

    if product:
        content = f"""
            <h2>Warehouse Stock Availability (Silent Error Endpoint)</h2>
            <p><strong>Item:</strong> {product[0]}</p>
            <p><strong>Unit Price:</strong> ${product[1]:,}</p>
            <p style="color:green;font-weight:bold;">Status: IN STOCK & READY FOR DISPATCH</p>
            <a href="/">&larr; Back to Catalog</a>
        """
    else:
        content = """
            <h2>Warehouse Stock Availability</h2>
            <p style="color:#64748b;">Requested item is currently unavailable.</p>
            <a href="/">&larr; Back to Catalog</a>
        """

    html_page = render_template("layout.html", secure=APP_STATE["secure"], main_content=content)
    return apply_security_headers(make_response(html_page))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)