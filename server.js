const express = require("express");
const mysql = require("mysql2");
const cors = require("cors");
const bcrypt = require("bcrypt");   // password hashing
const path = require("path");

const app = express();

// -------------------- MIDDLEWARE --------------------
app.use(cors());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(__dirname));


// -------------------- DATABASE CONNECTION --------------------
const db = mysql.createConnection({
    host: "localhost",
    user: "root",
    password: "",       // MySQL Workbench password (change if needed)
    database: "logindb"
});

db.connect((err) => {
    if (err) {
        console.error("❌ Database NOT connected:", err.message);
    } else {
        console.log("✅ Database Connected Successfully");
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT,() => {
console.log("Server running")
});


// -------------------- REGISTER USER API --------------------
app.post("/register", async (req, res) => {
    const { fullname, email, password, confirmPassword } = req.body;

    if (!fullname || !email || !password || !confirmPassword) {
        return res.json({ success: false, message: "All fields are required" });
    }

    if (password !== confirmPassword) {
        return res.json({ success: false, message: "Passwords do not match" });
    }

    // Check if email already exists
    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, result) => {
        if (err) return res.json({ success: false, message: "Database error" });

        if (result.length > 0) {
            return res.json({ success: false, message: "Email already registered" });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Insert user
        db.query(
            "INSERT INTO users(fullname, email, password) VALUES (?, ?, ?)",
            [fullname, email, hashedPassword],
            (err, result) => {
                if (err) return res.json({ success: false, message: "Database error" });

                return res.json({ success: true, message: "Registration successful" });
            }
        );
    });
});


// -------------------- LOGIN API --------------------
app.post("/login", (req, res) => {
    const { email, password } = req.body;

    if (!email || !password)
        return res.json({ success: false, message: "Email and Password required" });

    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, result) => {
        if (err) return res.json({ success: false, message: "Database error" });

        if (result.length === 0)
            return res.json({ success: false, message: "User not found" });

        const user = result[0];

        // Check password
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch)
            return res.json({ success: false, message: "Incorrect password" });

        return res.json({ success: true, message: "Login successful" });
    });
});

// -------------------- START SERVER --------------------
app.listen(3000, () => {
    console.log("🚀 Server running on http://localhost:3000");
});
