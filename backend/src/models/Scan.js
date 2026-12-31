
import mongoose from "mongoose";

const findingSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
    },
    value: {
      type: String,
      required: true,
    },
    severity: {
      type: String,
      enum: ["info", "low", "medium", "high", "critical"],
      required: true,
    },
    detail: {
      type: String,
      required: true,
    },
  },
  { _id: false }
);

const domainAnalysisSchema = new mongoose.Schema(
  {
    hostname: {
      type: String,
      required: true,
    },
    registeredDomain: {
      type: String,
      default: null,
    },
    publicSuffix: {
      type: String,
      default: null,
    },
    subdomain: {
      type: String,
      default: null,
    },
    subdomainCount: {
      type: Number,
      default: null,
    },
    hostType: {
      type: String,
      enum: ["domain", "ip", "localhost", "invalid"],
      required: true,
    },
  },
  { _id: false }
);

const scanSchema = new mongoose.Schema(
  {
    submittedUrl: {
      type: String,
      required: true,
      maxlength: 2048,
    },

    normalizedUrl: {
      type: String,
      required: true,
      maxlength: 2048,
    },

    hostname: {
      type: String,
      required: true,
    },

    protocol: {
      type: String,
      enum: ["http:", "https:"],
      required: true,
    },

    domainAnalysis: {
      type: domainAnalysisSchema,
      required: true,
    },

    findings: {
      type: [findingSchema],
      default: [],
    },

    summary: {
      totalFindings: {
        type: Number,
        default: 0,
      },
      informational: {
        type: Number,
        default: 0,
      },
      low: {
        type: Number,
        default: 0,
      },
      medium: {
        type: Number,
        default: 0,
      },
    },

    disclaimer: {
      type: String,
      required: true,
    },

    scannedAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

const Scan = mongoose.model("Scan", scanSchema);

export default Scan;
