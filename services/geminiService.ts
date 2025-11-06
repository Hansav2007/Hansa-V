import { GoogleGenAI } from "@google/genai";
import { ThreatProfile } from "../types";

const ai = new GoogleGenAI({ apiKey: process.env.API_KEY });

export const generateThreatSummary = async (profile: ThreatProfile): Promise<string> => {
    const prompt = `
        You are TICE, a Threat Intelligence Correlation Engine.
        Based on the following structured threat profile JSON, generate a single, concise threat summary sentence.
        The summary should be human-readable and explain the key findings.
        For example: "Likely malicious C2 server with a high threat score, multiple abuse reports in the last 7 days, and associated with Russian APT activity."

        Threat Profile Data:
        ${JSON.stringify({
            ip: profile.ip,
            label: profile.label,
            threatScore: profile.threatScore,
            confidence: profile.confidence,
            mostLikelyCategory: profile.mostLikelyCategory,
            ageOfEvidenceDays: profile.ageOfEvidenceDays,
            riskFactors: profile.riskFactors,
            otxPulses: profile.otxPulses,
            geo: profile.geo,
        }, null, 2)}
    `;

    try {
        const response = await ai.models.generateContent({
            model: "gemini-2.5-flash", 
            contents: prompt,
            config: {
                temperature: 0.3,
                maxOutputTokens: 100,
            },
        });

        return response.text.trim();

    } catch (error) {
        console.error("Error generating summary with Gemini:", error);
        return "AI summary could not be generated.";
    }
};
