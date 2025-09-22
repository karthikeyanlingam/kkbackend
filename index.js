const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
require("dotenv").config();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");

const User = require("./model/User");
const Movie = require("./model/Movie");
const Review = require("./model/Review");

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "your_jwt_secret_key";

app.use(cors());
app.use(express.json());

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected"))
  .catch((err) => console.error("❌ MongoDB Connection Error:", err));

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token)
    return res.status(401).json({ success: false, message: "Access denied" });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err)
      return res.status(403).json({ success: false, message: "Invalid token" });
    req.user = user;
    next();
  });
};

app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res
        .status(400)
        .json({ success: false, message: "All fields required" });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid email format" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "Password must be ≥ 6 chars" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res
        .status(409)
        .json({ success: false, message: "Email already registered" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ name, email, password: hashedPassword });
    await newUser.save();

    const token = jwt.sign(
      { id: newUser._id, email: newUser.email },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.status(201).json({
      success: true,
      message: "User registered successfully",
      token,
    });
  } catch (err) {
    console.error("❌ Register Error:", err);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res
        .status(400)
        .json({ success: false, message: "Email and password required" });

    const user = await User.findOne({ email });
    if (!user)
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch)
      return res
        .status(401)
        .json({ success: false, message: "Invalid credentials" });

    const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, {
      expiresIn: "1h",
    });

    res.json({
      success: true,
      token,
      user: { id: user._id, name: user.name, email: user.email },
    });
  } catch (err) {
    console.error("❌ Login Error:", err);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/api/movies", authenticateToken, async (req, res) => {
  try {
    const { title, posterUrl, description, genres, releaseDate } = req.body;
    if (!title || !posterUrl || !description || !genres)
      return res
        .status(400)
        .json({ success: false, message: "Missing required fields" });

    if (!Array.isArray(genres) || genres.length === 0)
      return res
        .status(400)
        .json({ success: false, message: "Genres must be an array" });

    const newMovie = new Movie({
      title,
      posterUrl,
      description,
      genres,
      releaseDate: releaseDate || new Date(),
    });
    await newMovie.save();

    res.status(201).json({ success: true, movie: newMovie });
  } catch (err) {
    console.error("❌ Movie Save Error:", err);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/api/movies", async (req, res) => {
  try {
    const movies = await Movie.find().sort({ createdAt: -1 });
    res.json({ success: true, movies });
  } catch (err) {
    console.error("❌ Get Movies Error:", err);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/api/movies/:id", async (req, res) => {
  try {
    const movie = await Movie.findById(req.params.id);
    if (!movie)
      return res
        .status(404)
        .json({ success: false, message: "Movie not found" });
    res.json({ success: true, movie });
  } catch (err) {
    console.error("❌ Get Movie Error:", err);
    if (err.name === "CastError")
      return res
        .status(400)
        .json({ success: false, message: "Invalid movie ID" });
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.post("/api/reviews", authenticateToken, async (req, res) => {
  try {
    const { movieId, rating, reviewText } = req.body;
    if (!movieId || !rating || !reviewText)
      return res
        .status(400)
        .json({ success: false, message: "All fields required" });

    if (isNaN(rating) || rating < 1 || rating > 5)
      return res
        .status(400)
        .json({ success: false, message: "Rating must be 1–5" });

    const movie = await Movie.findById(movieId);
    if (!movie)
      return res
        .status(404)
        .json({ success: false, message: "Movie not found" });

    const existingReview = await Review.findOne({
      userId: req.user.id,
      movieId,
    });
    if (existingReview)
      return res
        .status(409)
        .json({ success: false, message: "Already reviewed this movie" });

    const review = new Review({
      userId: req.user.id,
      movieId,
      rating,
      reviewText,
    });
    await review.save();
    await review.populate("userId", "email");

    res.status(201).json({ success: true, review });
  } catch (err) {
    console.error("❌ Review Save Error:", err);
    if (err.name === "CastError")
      return res
        .status(400)
        .json({ success: false, message: "Invalid movie ID" });
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.get("/api/movies/:id/reviews", async (req, res) => {
  try {
    const movie = await Movie.findById(req.params.id);
    if (!movie)
      return res
        .status(404)
        .json({ success: false, message: "Movie not found" });

    const reviews = await Review.find({ movieId: req.params.id })
      .populate("userId", "email")
      .sort({ createdAt: -1 });

    res.json({ success: true, reviews });
  } catch (err) {
    console.error("❌ Get Reviews Error:", err);
    if (err.name === "CastError")
      return res
        .status(400)
        .json({ success: false, message: "Invalid movie ID" });
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

app.use((req, res) => {
  res.status(404).json({ success: false, message: "Endpoint not found" });
});

app.listen(process.env.PORT, () => {
  console.log(`🚀 Server running on port ${process.env.PORT}`);
});
