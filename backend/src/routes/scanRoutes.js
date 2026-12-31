
import express from "express";
import { createScan } from "../controllers/scanController.js";

const router = express.Router();

// Submit and analyze a URL
router.post("/", createScan);

export default router;
