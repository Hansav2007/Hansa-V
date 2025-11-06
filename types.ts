export interface Geo {
  country: string;
  city: string;
  latitude: number;
  longitude: number;
}

export interface ASN {
  asn: number;
  owner: string;
  registry: string;
}

export interface Port {
  port: number;
  protocol: 'TCP' | 'UDP';
  banner: string | null;
  product: string;
  version: string;
}

export interface Vulnerability {
  cve: string;
  cvss: number;
  source: string;
}

export interface PassiveDNS {
    domain: string;
    lastSeen: string;
}

export interface RelatedUrl {
    url: string;
    source: string;
}

export interface BlacklistHit {
    source: string;
    listed: boolean;
}

export interface OTXPulse {
    name: string;
    tags: string[];
}

export interface ScoreBreakdown {
    source: string;
    score: number;
}

export interface Evidence {
    timestamp: string;
    source: string;
    description: string;
}

export interface ThreatProfile {
  ip: string;
  label: 'malicious' | 'suspicious' | 'benign';
  threatScore: number;
  confidence: number;
  firstSeen: string;
  lastSeen: string;
  geo: Geo;
  asn: ASN;
  reverseDns: string;
  hostnames: string[];
  openPorts: Port[];
  vulnerabilities: Vulnerability[];
  passiveDns: PassiveDNS[];
  relatedUrls: RelatedUrl[];
  blacklistHits: BlacklistHit[];
  greyNoiseClassification: 'malicious' | 'benign' | 'scanner' | 'unknown';
  otxPulses: OTXPulse[];
  whois: string;
  riskFactors: string[];
  mostLikelyCategory: string;
  ageOfEvidenceDays: number;
  scoreBreakdown: ScoreBreakdown[];
  summary: string;
}
