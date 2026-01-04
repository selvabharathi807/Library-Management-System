const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const session = require('express-session');

const app = express();
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
    secret: 'library_secret',
    resave: false,
    saveUninitialized: true
}));

const usersFile = './data/users.json';
const booksFile = './data/books.json';

// Utility functions
function readJSON(path) {
    return JSON.parse(fs.readFileSync(path, 'utf-8'));
}

function writeJSON(path, data) {
    fs.writeFileSync(path, JSON.stringify(data, null, 2));
}

// --- Create default admin if not exists ---
let users = readJSON(usersFile);
if (!users.find(u => u.username === 'admin')) {
    users.push({
        username: 'admin',
        password: bcrypt.hashSync('admin123', 8),
        isAdmin: true
    });
    writeJSON(usersFile, users);
}

// --- Middleware ---
function requireLogin(req, res, next) {
    if (!req.session.user) return res.status(401).send('Please login');
    next();
}

function requireAdmin(req, res, next) {
    if (!req.session.user || !req.session.user.isAdmin) 
        return res.status(403).send('Admin access only');
    next();
}

// --- Routes ---

// Registration
app.post('/register', (req, res) => {
    const { username, password } = req.body;
    let users = readJSON(usersFile);
    if (users.find(u => u.username === username)) {
        return res.send('Username already exists');
    }
    const hashedPassword = bcrypt.hashSync(password, 8);
    users.push({ username, password: hashedPassword, isAdmin: false });
    writeJSON(usersFile, users);
    res.send('User registered! <a href="/login.html">Login</a>');
});

// Login
app.post('/login', (req, res) => {
    const { username, password } = req.body;
    const users = readJSON(usersFile);
    const user = users.find(u => u.username === username);
    if (user && bcrypt.compareSync(password, user.password)) {
        req.session.user = user;
        res.redirect('/dashboard.html');
    } else {
        res.send('Invalid username or password');
    }
});

// Logout
app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/login.html');
});

// Get books
app.get('/books', requireLogin, (req, res) => {
    const books = readJSON(booksFile);
    res.json(books);
});

// Add book (admin only)
app.post('/add-book', requireAdmin, (req, res) => {
    const { title, author } = req.body;
    const books = readJSON(booksFile);
    const id = Date.now();
    books.push({ id, title, author });
    writeJSON(booksFile, books);
    res.redirect('/dashboard.html');
});

// Delete book (admin only)
app.post('/delete-book', requireAdmin, (req, res) => {
    const { id } = req.body;
    let books = readJSON(booksFile);
    books = books.filter(b => b.id != id);
    writeJSON(booksFile, books);
    res.redirect('/dashboard.html');
});

// Edit book (admin only)
app.post('/edit-book', requireAdmin, (req, res) => {
    const { id, title, author } = req.body;
    const books = readJSON(booksFile);
    const book = books.find(b => b.id == id);
    if (book) {
        book.title = title;
        book.author = author;
        writeJSON(booksFile, books);
    }
    res.redirect('/dashboard.html');
});

// --- Start server ---
app.listen(3000, () => console.log('Server running at http://localhost:3000'));
