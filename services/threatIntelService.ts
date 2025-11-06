// This is a mock backend service that simulates fetching from multiple APIs,
// then running correlation and scoring logic.

import { ThreatProfile } from '../types';

// --- SCORING AND CORRELATION LOGIC ---

const SOURCE_WEIGHTS = {
    AbuseIPDB: 0.25,
    VirusTotal: 0.2,
    Shodan: 0.15,
    GreyNoise: 0.15,
    OTX: 0.15,
    Spamhaus: 0.1,
};

const calculateThreatScore = (rawData: any, riskFactors: string[]): { finalScore: number, scoreBreakdown: any[] } => {
    let finalScore = 0;
    const scoreBreakdown = [];

    // AbuseIPDB score contribution
    if (rawData.abuseipdb?.data) {
        const abuseScore = rawData.abuseipdb.data.abuseConfidenceScore;
        const weightedScore = abuseScore * SOURCE_WEIGHTS.AbuseIPDB;
        finalScore += weightedScore;
        scoreBreakdown.push({ source: 'AbuseIPDB', score: Math.round(weightedScore) });
    }

    // VirusTotal score contribution
    if (rawData.virustotal?.data?.attributes?.last_analysis_stats) {
        const maliciousCount = rawData.virustotal.data.attributes.last_analysis_stats.malicious;
        // Simple heuristic: score is 10x malicious count, capped at 100
        const vtScore = Math.min(maliciousCount * 10, 100);
        const weightedScore = vtScore * SOURCE_WEIGHTS.VirusTotal;
        finalScore += weightedScore;
        scoreBreakdown.push({ source: 'VirusTotal', score: Math.round(weightedScore) });
    }
    
    // GreyNoise contribution (can be negative)
    if (rawData.greynoise?.classification === 'benign') {
        finalScore -= 10; // Benign scanners reduce score
        scoreBreakdown.push({ source: 'GreyNoise', score: -10 });
    } else if (rawData.greynoise?.classification === 'malicious') {
        const weightedScore = 80 * SOURCE_WEIGHTS.GreyNoise;
        finalScore += weightedScore;
        scoreBreakdown.push({ source: 'GreyNoise', score: Math.round(weightedScore) });
    }

    // OTX Pulses contribution
    if (rawData.otx?.pulse_info?.count > 0) {
        const pulseScore = Math.min(rawData.otx.pulse_info.count * 15, 100);
        const weightedScore = pulseScore * SOURCE_WEIGHTS.OTX;
        finalScore += weightedScore;
        scoreBreakdown.push({ source: 'OTX', score: Math.round(weightedScore) });
    }
    
    // ASN Reputation rule
    if (rawData.team_cymru?.asn_description?.includes("ABUSE")) {
        finalScore += 10;
        riskFactors.push("Poor ASN Reputation");
    }

    // Recent evidence rule
    const lastSeenDate = new Date(rawData.abuseipdb.data.lastReportedAt);
    const daysSinceLastSeen = (new Date().getTime() - lastSeenDate.getTime()) / (1000 * 3600 * 24);
    if (daysSinceLastSeen < 7) {
        finalScore *= 1.3; // 30% weight increase for recent evidence
    }
    
    // Exposed services rule
    if (riskFactors.includes("Exposed RDP/SMB")) {
        finalScore += 15;
    }

    return { finalScore: Math.min(Math.round(finalScore), 100), scoreBreakdown };
};

const calculateConfidence = (rawData: any, daysSinceLastSeen: number): number => {
    let positiveSources = 0;
    if (rawData.abuseipdb?.data?.abuseConfidenceScore > 0) positiveSources++;
    if (rawData.virustotal?.data?.attributes?.last_analysis_stats?.malicious > 0) positiveSources++;
    if (rawData.greynoise?.classification === 'malicious') positiveSources++;
    if (rawData.otx?.pulse_info?.count > 0) positiveSources++;
    if (rawData.spamhaus?.listed) positiveSources++;

    const isRecent = daysSinceLastSeen < 30;
    
    const confidence = 0.2 + (0.15 * Math.min(positiveSources, 5)) + (isRecent ? 0.4 : 0.1);
    
    return Math.min(1.0, Math.round(confidence * 100) / 100);
};


// --- MOCK API FETCHER & PROCESSOR ---

export const getThreatProfile = async (ip: string): Promise<ThreatProfile> => {
  console.log(`Simulating backend lookup for ${ip}...`);

  // 1. Simulate fetching from multiple raw sources
  await new Promise(resolve => setTimeout(resolve, 1500));
  const rawData = getMockRawData(ip); // This function returns a large, messy object

  // 2. Run Correlation Logic
  const riskFactors: string[] = [];
  if (rawData.shodan?.ports?.includes(3389) || rawData.shodan?.ports?.includes(445)) {
      riskFactors.push("Exposed RDP/SMB");
  }
  if (rawData.spamhaus?.listed) {
      riskFactors.push("Spamhaus Listed");
  }
  
  // 3. Calculate Score & Confidence
  const { finalScore, scoreBreakdown } = calculateThreatScore(rawData, riskFactors);
  const lastSeenDate = new Date(rawData.abuseipdb.data.lastReportedAt);
  const ageOfEvidenceDays = Math.round((new Date().getTime() - lastSeenDate.getTime()) / (1000 * 3600 * 24));
  const confidence = calculateConfidence(rawData, ageOfEvidenceDays);

  // 4. Classify Label
  let label: 'malicious' | 'suspicious' | 'benign';
  if (finalScore >= 65) label = 'malicious';
  else if (finalScore >= 45) label = 'suspicious';
  else label = 'benign';

  // 5. Assemble the final, structured ThreatProfile
  const profile: ThreatProfile = {
      ip: rawData.ipAddress,
      label: label,
      threatScore: finalScore,
      confidence: confidence,
      firstSeen: "2023-01-15T08:30:00Z", // Mocked
      lastSeen: rawData.abuseipdb.data.lastReportedAt,
      geo: {
          country: rawData.ipinfo.country,
          city: rawData.ipinfo.city,
          latitude: 55.7558, // Mocked Moscow lat/lon
          longitude: 37.6173,
      },
      asn: {
          asn: parseInt(rawData.team_cymru.asn, 10),
          owner: rawData.team_cymru.asn_description,
          registry: "RIPE NCC", // Mocked
      },
      reverseDns: rawData.ipinfo.hostname,
      hostnames: rawData.securitytrails.passive_dns_history.map((d: any) => d.hostname),
      openPorts: rawData.shodan.ports.map((p: number) => ({
          port: p,
          protocol: 'TCP',
          banner: rawData.shodan.services[`${p}/tcp`]?.banner || "No banner retrieved",
          product: rawData.shodan.services[`${p}/tcp`]?.product || "Unknown",
          version: rawData.shodan.services[`${p}/tcp`]?.version || "N/A",
      })),
      vulnerabilities: rawData.shodan.vulns.map((v: string) => ({
          cve: v,
          cvss: v === 'CVE-2023-1234' ? 9.8 : 7.5, // Mocked
          source: "Shodan",
      })),
      passiveDns: rawData.securitytrails.passive_dns_history.map((d: any) => ({ domain: d.hostname, lastSeen: d.last_seen })),
      relatedUrls: [{ url: `http://${rawData.securitytrails.passive_dns_history[0]?.hostname}/malware.exe`, source: 'VirusTotal' }],
      blacklistHits: [{ source: 'Spamhaus', listed: rawData.spamhaus.listed }],
      // Fix: Add type assertion to match the ThreatProfile's union type for greyNoiseClassification.
      greyNoiseClassification: rawData.greynoise.classification as 'malicious' | 'benign' | 'scanner' | 'unknown',
      otxPulses: rawData.otx.pulse_info.pulses.map((p: any) => ({ name: p.name, tags: p.tags })),
      whois: rawData.virustotal.data.attributes.whois,
      riskFactors: riskFactors,
      mostLikelyCategory: "C2 Server", // Mocked
      ageOfEvidenceDays: ageOfEvidenceDays,
      scoreBreakdown: scoreBreakdown,
      summary: "", // This will be populated by Gemini
  };

  return profile;
};

// This function provides a large, messy, aggregated mock data object,
// simulating the result of combining data from many different APIs.
const getMockRawData = (ip: string) => ({
    ipAddress: ip,
    abuseipdb: { 
      data: {
        abuseConfidenceScore: 95,
        totalReports: 152,
        lastReportedAt: new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString(), // 3 days ago
      }
    },
    virustotal: {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 12, suspicious: 1, undetected: 57 },
          reputation: -50,
          whois: "Registrar: REG.RU LLC\nCreation Date: 2022-08-15\nExpiration Date: 2024-08-15",
        }
      }
    },
    shodan: {
      ports: [22, 80, 443, 3389, 8080],
      services: {
        "22/tcp": { product: "OpenSSH", version: "8.2p1", banner: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" },
        "80/tcp": { product: "nginx", version: "1.18.0", banner: "Server: nginx/1.18.0 (Ubuntu)" },
        "443/tcp": { product: "nginx", version: "1.18.0", banner: "Server: nginx/1.18.0 (Ubuntu)" },
        "3389/tcp": { product: "Microsoft Terminal Services", version: "", banner: null },
        "8080/tcp": { product: "Apache Tomcat", version: "9.0.50", banner: "HTTP/1.1 404" },
      },
      vulns: ["CVE-2023-1234", "CVE-2022-5678"],
      location: { country_name: "Russia", city: "Moscow" },
    },
    securitytrails: {
      passive_dns_history: [
        { hostname: "malicious-site.ru", last_seen: "2023-10-25" },
        { hostname: "phishing-portal.ru", last_seen: "2023-10-22" },
      ]
    },
    ipinfo: {
        ip: ip,
        hostname: "host.example.com",
        city: "Moscow",
        country: "RU",
        org: "AS8359 MTS PJSC",
    },
    greynoise: {
        ip: ip,
        noise: false,
        riot: true,
        classification: 'malicious',
        name: 'C2 Server',
    },
    otx: {
        pulse_info: {
            count: 2,
            pulses: [
                { name: "Russian APT Activity", tags: ["apt28", "fancy bear"] },
                { name: "Cobalt Strike C2", tags: ["c2", "cobalt strike"] }
            ]
        }
    },
    team_cymru: {
        asn: "8359",
        asn_description: "MTS-AS, RU - KNOWN FOR ABUSE"
    },
    spamhaus: {
        listed: true
    }
  });