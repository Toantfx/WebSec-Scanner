import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")


def init_target_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DROP TABLE IF EXISTS products")
    cursor.execute("""
        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL,
            price INTEGER NOT NULL,
            description TEXT NOT NULL
        )
    """)
    cursor.executemany(
        "INSERT INTO products (product_name, price, description) VALUES (?, ?, ?)",
        [
            ("Laptop Dell XPS 13", 1200, "Ultralight developer laptop with Intel Core i7 processor."),
            ("Keychron K2 Mechanical Keyboard", 85, "Wireless 75% mechanical keyboard for Windows and macOS."),
            ("Logitech MX Master 3 Mouse", 99, "Ergonomic wireless mouse designed for software engineers."),
            ("LG UltraGear 27-inch Monitor", 320, "144Hz IPS gaming and productivity display."),
        ],
    )
    conn.commit()
    conn.close()