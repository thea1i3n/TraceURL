
import Scan from "../models/Scan.js";
import { validateUrl } from "../utils/urlValidator.js";
import { analyzeUrl } from "../services/urlAnalyzer.js";

export async function createScan(req, res) {
  try {
    const { url } = req.body;

    if (typeof url !== "string" || !url.trim()) {
      return res.status(400).json({
        success: false,
        message: "A URL is required.",
      });
    }

    let urlData;

    try {
      urlData = validateUrl(url);
    } catch (error) {
      return res.status(400).json({
        success: false,
        message: error.message,
      });
    }

    const analysis = analyzeUrl(urlData);

    const scan = await Scan.create({
      submittedUrl: urlData.originalUrl,
      normalizedUrl: urlData.normalizedUrl,
      hostname: urlData.hostname,
      protocol: urlData.protocol,
      domainAnalysis: analysis.domainAnalysis,
      findings: analysis.findings,
      summary: analysis.summary,
      disclaimer: analysis.disclaimer,
    });

    return res.status(201).json({
      success: true,
      message: "URL analysis completed.",
      scan: {
        id: scan._id,
        submittedUrl: scan.submittedUrl,
        normalizedUrl: scan.normalizedUrl,
        hostname: scan.hostname,
        protocol: scan.protocol,
        domainAnalysis: scan.domainAnalysis,
        findings: scan.findings,
        summary: scan.summary,
        disclaimer: scan.disclaimer,
        scannedAt: scan.scannedAt,
      },
    });
  } catch (error) {
    console.error("Scan creation error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to analyze this URL right now.",
    });
  }
}

export async function getScans(req, res) {
  try {
    const limit = Math.min(
      Math.max(Number.parseInt(req.query.limit, 10) || 20, 1),
      100
    );

    const scans = await Scan.find()
      .sort({ scannedAt: -1 })
      .limit(limit)
      .select("-__v")
      .lean();

    return res.status(200).json({
      success: true,
      count: scans.length,
      scans,
    });
  } catch (error) {
    console.error("Scan history error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve scan history.",
    });
  }
}

export async function getScanById(req, res) {
  try {
    const { id } = req.params;

    if (!/^[a-f\d]{24}$/i.test(id)) {
      return res.status(400).json({
        success: false,
        message: "Invalid scan ID.",
      });
    }

    const scan = await Scan.findById(id).select("-__v").lean();

    if (!scan) {
      return res.status(404).json({
        success: false,
        message: "Scan not found.",
      });
    }

    return res.status(200).json({
      success: true,
      scan,
    });
  } catch (error) {
    console.error("Scan retrieval error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve scan.",
    });
  }
}
