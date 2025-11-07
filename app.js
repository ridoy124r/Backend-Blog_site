const express = require('express');
const cookieParser = require('cookie-parser');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcrypt');
const jwt = require("jsonwebtoken")

// --- Initialization ---
const app = express();
const prisma = new PrismaClient();

// Middleware 
app.set('view engine', 'ejs');
app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(cookieParser());

// Route
app.get("/", (req, res) => {
   
    res.render("index");
});

app.get("/login", (req, res) => {
   
    res.render("login");
});

app.get('/profile', isLoggedIn, (req, res) => {
    
    res.render("profile");
})


app.post('/register', async (req, res) => {
    let { email, name, password } = req.body;

    let user = await prisma.user.findUnique({ where: { email } });
    if (user) return res.status(500).send("User Already Registered");

    bcrypt.genSalt(10, (err, salt) => {
        if (err) return res.status(500).send("Error generating salt");

        bcrypt.hash(password, salt, async (err, hash) => {
            if (err) return res.status(500).send("Error hashing password");

            const newUser = await prisma.user.create({
                data: {
                    email: email,
                    name: name,
                    password: hash,
                },
                select: {
                    id: true,
                    name: true,
                    email: true,
                }
            });
              
           let token = jwt.sign(
                { email: email, user_id: newUser.id }, 
                "password"
            );

            res.cookie("token", token);
            res.send("Login successful");
            res.redirect('/profile')
             
            res.status(201).json(newUser);
        });
    });
});




app.post('/login', async (req, res) => {
    let { email, password } = req.body;

    // Check if user exists
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(404).send("User not found");

    // Compare passwords
    bcrypt.compare(password, user.password, (err, isMatch) => {
        if (err) return res.status(500).send("Error comparing passwords");
        if (!isMatch) return res.status(401).send("Invalid password");

        // Generate token
        let token = jwt.sign(
            { email: user.email, user_id: user.id },
            "password"
        );

        // Send cookie + response
        res.cookie("token", token);
        res.redirect("/profile");
    });
});






// app.post('/post', async (req, res) => {
//     try {
       
//         const token = req.cookies.token;
//         if (!token) return res.status(401).send("No token provided");

//         // ✅ Verify token
//         const decoded = jwt.verify(token, "password");

//         // ✅ Get data from body
//         const { content } = req.body;

//         // ✅ Create a new post linked to the logged-in user
//         const newPost = await prisma.post.create({
//             data: {
//                 content: content,
//                 userId: decoded.user_id
//             },
//             select: {
//                 id: true,
//                 content: true,
//                 date: true,
//                 user: {
//                     select: { id: true, name: true, email: true }
//                 }
//             }
//         });

//         res.status(201).json({
//             message: "Post created successfully",
//             post: newPost
//         });
//     } catch (error) {
//         console.error(error);
//         res.status(500).send("Error creating post");
//     }
// });


function isLoggedIn(req, res, next) {
    // Check if cookie exists and not empty
    if (!req.cookies.token || req.cookies.token === "") {
        return res.send("You must be logged in");
    } else {
        // Verify token using callback
        jwt.verify(req.cookies.token, "password", (err, data) => {
            if (err) {
                return res.status(401).send("Invalid token");
            }
            req.user = data;
            next();
        });
    }
}


app.get("/logout", (req, res) => {
   res.cookie("token", "")
    res.redirect('/login')
});



//server 
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});