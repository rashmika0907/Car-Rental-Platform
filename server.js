// server.js
import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { PrismaClient } from "@prisma/client";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();
const app = express();
const prisma = new PrismaClient();

// Needed to serve static files
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(express.static(path.join(__dirname, "public")));

app.use(cors());
app.use(express.json());

// Middleware to protect routes
const authenticate = (req, res, next) => {
  const token = req.header("Authorization")?.replace("Bearer ", "");
  if (!token) return res.status(401).json({ error: "No token provided" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
};

// ----------- Root Route --------------
app.get("/", (req, res) => {
  // Redirect to frontend automatically
  res.redirect("/index.html");
});

// ----------- Auth Routes --------------
app.post("/api/auth/register", async (req, res) => {
  const { name, email, password } = req.body;
  try {
    const existingUser = await prisma.user.findUnique({ where: { email } });
    if (existingUser) return res.status(400).json({ error: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: { name, email, password: hashedPassword },
    });
    res.status(201).json({ message: "User created", userId: user.id });
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return res.status(404).json({ error: "User not found" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: "Invalid credentials" });

    const token = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: "1h" });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

// ----------- Car Routes --------------
app.get("/api/cars", async (req, res) => {
  try {
    const cars = await prisma.car.findMany();
    res.json(cars);
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

app.post("/api/cars", authenticate, async (req, res) => {
  const { name, model, pricePerDay } = req.body;
  try {
    const car = await prisma.car.create({ data: { name, model, pricePerDay } });
    res.status(201).json(car);
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

// ----------- Booking Routes --------------
app.get("/api/bookings", authenticate, async (req, res) => {
  try {
    const bookings = await prisma.booking.findMany({
      where: { userId: req.user.id },
      include: { car: true }
    });
    res.json(bookings);
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

app.post("/api/bookings", authenticate, async (req, res) => {
  const { carId, startDate, endDate } = req.body;
  try {
    const car = await prisma.car.findUnique({ where: { id: parseInt(carId) } });
    if (!car) return res.status(404).json({ error: "Car not found" });
    if (!car.available) return res.status(400).json({ error: "Car not available" });

    const booking = await prisma.booking.create({
      data: {
        userId: req.user.id,
        carId: parseInt(carId),
        startDate: new Date(startDate),
        endDate: new Date(endDate),
      },
    });

    await prisma.car.update({ where: { id: parseInt(carId) }, data: { available: false } });
    res.status(201).json(booking);
  } catch (err) {
    res.status(500).json({ error: "Server error", details: err.message });
  }
});

// ----------- Start Server --------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
