
import "dotenv/config";
import { GoogleGenAI } from "@google/genai";

const apiKey = process.env.GEMINI_API_KEY;

if (!apiKey) {
  console.error("Missing GEMINI_API_KEY");
  process.exit(1);
}

const ai = new GoogleGenAI({
  apiKey,
  httpOptions: { timeout: 30000 },
});

try {
  console.log("Testing Gemini connection...");

  const response = await ai.models.generateContent({
    model: process.env.GEMINI_MODEL || "gemini-3.8-flash",
    contents: "Say hello to FlowRescue AI in one sentence.",
  });

  console.log("Gemini response:", response.text);
} catch (error) {
  console.error("Gemini request failed:", Number.isInteger(error?.status) ? `status ${error.status}` : "request error");
}
