import React, { useState } from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip } from 'recharts';
import IpInputForm from './components/IpInputForm';
import ThreatScoreGauge from './components/ThreatScoreGauge';
import ReportCard from './components/ReportCard';
import { getThreatProfile } from './services/threatIntelService';
import { generateThreatSummary } from './services/geminiService';
import { ThreatProfile, Port, PassiveDNS } from './types';
import { SummaryIcon, ScoreIcon, CategoryIcon, DetailsIcon, ShieldIcon, ServerIcon, FileTextIcon, DnsIcon, BugIcon, MapPinIcon, TimelineIcon, DownloadIcon, AlertTriangleIcon, ListIcon, GlobeIcon, Share2Icon } from './components/Icons';

// --- NEW SUB-COMPONENTS ---

const ThreatProfileHeader: React.FC<{ profile: ThreatProfile }> = ({ profile }) => {
    const getLabelClass = (label: string) => {
        if (label === 'malicious') return 'bg-red-500 text-white';
        if (label === 'suspicious') return 'bg-amber-500 text-white';
        return 'bg-green-500 text-white';
    };

    return (
        <div className="bg-gray-800 p-4 rounded-lg shadow-lg flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 border-l-4 border-brand-blue">
            <div>
                <h2 className="text-3xl font-bold text-white flex items-center gap-3">
                    {profile.ip} 
                    <span className={`text-sm font-semibold px-3 py-1 rounded-full ${getLabelClass(profile.label)}`}>
                        {profile.label.toUpperCase()}
                    </span>
                </h2>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-gray-400 mt-2">
                    <span className="flex items-center gap-1"><GlobeIcon className="h-4 w-4" /> {profile.geo.city}, {profile.geo.country}</span>
                    <span className="flex items-center gap-1"><Share2Icon className="h-4 w-4" /> ASN: {profile.asn.asn} ({profile.asn.owner})</span>
                </div>
            </div>
            <div className="text-right">
                <p className="text-gray-400">Confidence</p>
                <p className="text-2xl font-bold text-brand-blue">{(profile.confidence * 100).toFixed(0)}%</p>
            </div>
        </div>
    );
};

const ScoreBreakdownChart: React.FC<{ data: any[] }> = ({ data }) => {
    const COLORS = ['#0ea5e9', '#0284c7', '#38bdf8', '#7dd3fc', '#0891b2'];
    return (
        <div style={{ width: '100%', height: 250 }}>
            <ResponsiveContainer>
                <PieChart>
                    <Pie data={data} dataKey="score" nameKey="source" cx="50%" cy="50%" innerRadius={60} outerRadius={80} fill="#8884d8" paddingAngle={5}>
                        {data.map((entry, index) => <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />)}
                    </Pie>
                    <RechartsTooltip contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155' }}/>
                </PieChart>
            </ResponsiveContainer>
        </div>
    );
};

const WorldMap: React.FC<{ geo: any }> = ({ geo }) => (
    <div className="h-full flex items-center justify-center bg-gray-900/50 rounded-md p-4 min-h-[250px]">
        <div className="relative">
            {/* Simplified world map SVG background */}
            <svg viewBox="0 0 1000 500" className="w-full h-auto" fill="#334155">
                <path d="M500 250 L450 230 L400 260 L350 240 L300 280 L250 260 L200 300 L150 280 L100 320 L50 300 L0 340 V500 H1000 V0 L950 40 L900 20 L850 60 L800 40 L750 80 L700 60 L650 100 L600 80 L550 120 Z" fill="#1e293b"/>
                <path d="M220 180 L250 160 L280 190 L300 170 L330 200 L350 180 L380 210 L400 190 L420 220 L440 200" fill="#1e293b" />
            </svg>
            <div className="absolute text-red-500" style={{ top: '45%', left: '70%' }}>
                <MapPinIcon className="h-8 w-8 -translate-x-1/2 -translate-y-full" />
                <span className="absolute top-0 left-full ml-2 text-white bg-gray-900/80 px-2 py-1 rounded text-xs whitespace-nowrap">{geo.city}, {geo.country}</span>
            </div>
        </div>
    </div>
);

const EvidenceTimeline: React.FC<{ evidence: any[] }> = ({ evidence }) => (
    <div className="pt-4 space-y-4">
        {evidence.map((item, index) => (
            <div key={index} className="flex items-start gap-3">
                <div className="bg-brand-blue/20 text-brand-blue rounded-full h-8 w-8 flex-shrink-0 flex items-center justify-center"><TimelineIcon className="h-5 w-5"/></div>
                <div>
                    <p className="font-semibold text-gray-200">{item.description}</p>
                    <p className="text-xs text-gray-400">{item.source} - {new Date(item.timestamp).toLocaleDateString()}</p>
                </div>
            </div>
        ))}
    </div>
);

const ActionCenter: React.FC<{ ip: string; profile: any }> = ({ ip, profile }) => {
    const generateBlockRule = () => alert(`Firewall Rule:\n\niptables -A INPUT -s ${ip} -j DROP`);
    const exportJson = () => {
        const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(profile, null, 2));
        const downloadAnchorNode = document.createElement('a');
        downloadAnchorNode.setAttribute("href", dataStr);
        downloadAnchorNode.setAttribute("download", `tice_report_${ip}.json`);
        document.body.appendChild(downloadAnchorNode);
        downloadAnchorNode.click();
        downloadAnchorNode.remove();
    };

    return (
        <div className="pt-4 flex flex-col sm:flex-row gap-3">
            <button onClick={generateBlockRule} className="w-full bg-red-800/50 hover:bg-red-700/50 border border-red-700 text-white font-bold py-2 px-4 rounded-md transition duration-300 flex items-center justify-center gap-2">
                <AlertTriangleIcon className="h-5 w-5" /> Generate Block Rule
            </button>
            <button onClick={exportJson} className="w-full bg-gray-700 hover:bg-gray-600 text-white font-bold py-2 px-4 rounded-md transition duration-300 flex items-center justify-center gap-2">
                <DownloadIcon className="h-5 w-5" /> Export JSON
            </button>
        </div>
    );
};

// --- MAIN APP COMPONENT ---

function App() {
  const [ipAddress, setIpAddress] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [threatProfile, setThreatProfile] = useState<ThreatProfile | null>(null);

  const handleAnalyze = async (ip: string) => {
    setIsLoading(true);
    setError(null);
    setThreatProfile(null);

    try {
      // Step 1: Get correlated and scored profile from the "backend"
      const profile = await getThreatProfile(ip);

      // Step 2: Use Gemini to generate the human-readable summary
      const summary = await generateThreatSummary(profile);
      
      // Step 3: Combine and set the final state
      setThreatProfile({ ...profile, summary });

    } catch (e: any) {
      setError(e.message || 'An unknown error occurred.');
    } finally {
      setIsLoading(false);
    }
  };
  
  const renderTable = (data: (Port | PassiveDNS)[], type: 'ports' | 'dns') => (
    <div className="overflow-x-auto max-h-60">
      <table className="w-full text-sm text-left text-gray-400">
        <thead className="text-xs text-gray-400 uppercase bg-gray-700/50 sticky top-0">
          <tr>
            {type === 'ports' && <th className="px-4 py-2">Port/Proto</th>}
            {type === 'ports' && <th className="px-4 py-2">Service</th>}
            {type === 'dns' && <th className="px-4 py-2">Domain</th>}
            {type === 'dns' && <th className="px-4 py-2">Last Seen</th>}
          </tr>
        </thead>
        <tbody>
          {data.map((row, rowIndex) => (
            <tr key={rowIndex} className="border-b border-gray-700 hover:bg-gray-700/50">
              {type === 'ports' && (row as Port) && <>
                <td className="px-4 py-2 font-semibold text-gray-200">{(row as Port).port}/{(row as Port).protocol}</td>
                <td className="px-4 py-2">{(row as Port).product} {(row as Port).version}</td>
              </>}
               {type === 'dns' && (row as PassiveDNS) && <>
                <td className="px-4 py-2 font-semibold text-gray-200">{(row as PassiveDNS).domain}</td>
                <td className="px-4 py-2">{(row as PassiveDNS).lastSeen}</td>
              </>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="bg-gradient-to-br from-gray-900 to-slate-900 min-h-screen text-gray-300 font-sans">
      <header className="bg-gray-800/50 backdrop-blur-sm p-4 sticky top-0 z-10 border-b border-gray-700/50">
        <div className="container mx-auto max-w-7xl">
          <h1 className="text-3xl font-bold text-white text-center">
            <span className="text-brand-blue">TICE</span> - AI-Driven Threat Intelligence
          </h1>
        </div>
      </header>
      <main className="container mx-auto p-4 sm:p-6 max-w-7xl">
        <section className="mb-8">
          <IpInputForm 
            ipAddress={ipAddress}
            setIpAddress={setIpAddress}
            onAnalyze={handleAnalyze}
            isLoading={isLoading}
          />
        </section>

        {isLoading && (
          <div className="flex flex-col items-center justify-center text-center p-8 bg-gray-800 rounded-lg shadow-lg">
             <div className="loader ease-linear rounded-full border-4 border-t-4 border-gray-600 h-12 w-12 mb-4 animate-spin"></div>
            <h2 className="text-xl font-semibold text-white">Correlating Threat Data...</h2>
            <p className="text-gray-400">Gemini is analyzing intelligence from multiple sources. Please wait.</p>
          </div>
        )}

        {error && (
          <div className="bg-red-900/50 border border-red-700 text-red-300 px-4 py-3 rounded-lg relative" role="alert">
            <strong className="font-bold">Error: </strong>
            <span className="block sm:inline">{error}</span>
          </div>
        )}

        {threatProfile && (
            <div className="flex flex-col gap-6 animate-fade-in">
                <ThreatProfileHeader profile={threatProfile} />

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    {/* Left Column */}
                    <div className="lg:col-span-2 flex flex-col gap-6">
                        <ReportCard title="Gemini AI Summary" icon={<SummaryIcon />}>
                            <p className="text-gray-300 pt-4 leading-relaxed text-lg">{threatProfile.summary}</p>
                        </ReportCard>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                             <ReportCard title="Score Breakdown" icon={<CategoryIcon />}>
                                <ScoreBreakdownChart data={threatProfile.scoreBreakdown} />
                            </ReportCard>
                            <ReportCard title="Geolocation Threat Map" icon={<MapPinIcon />}>
                                <WorldMap geo={threatProfile.geo} />
                            </ReportCard>
                        </div>
                    </div>

                    {/* Right Column */}
                    <div className="flex flex-col gap-6">
                        <ReportCard title="Threat Score" icon={<ScoreIcon />}>
                            <ThreatScoreGauge score={threatProfile.threatScore} />
                        </ReportCard>
                         <ReportCard title="Risk Factors" icon={<AlertTriangleIcon />}>
                           <div className="pt-4 space-y-2">
                            {threatProfile.riskFactors.length > 0 ? (
                                threatProfile.riskFactors.map(factor => (
                                    <p key={factor} className="text-sm bg-amber-900/50 border border-amber-700/50 px-3 py-1 rounded-md">{factor}</p>
                                ))
                            ) : (<p className="text-sm text-gray-400">No specific risk factors identified.</p>)}
                            </div>
                        </ReportCard>
                    </div>
                </div>

                {/* Bottom Row */}
                 <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    <ReportCard title="Open Ports & Services" icon={<ServerIcon />}>
                        <div className="pt-4">{renderTable(threatProfile.openPorts, 'ports')}</div>
                    </ReportCard>
                     <ReportCard title="Passive DNS" icon={<DnsIcon />}>
                        <div className="pt-4">{renderTable(threatProfile.passiveDns, 'dns')}</div>
                    </ReportCard>
                    <ReportCard title="Evidence Timeline" icon={<TimelineIcon />}>
                        <EvidenceTimeline evidence={[
                            { timestamp: threatProfile.lastSeen, source: 'AbuseIPDB', description: `Reported for malicious activity` },
                             { timestamp: '2023-10-22T10:00:00Z', source: 'OTX', description: `Linked to 'Cobalt Strike C2' pulse` },
                        ]} />
                    </ReportCard>
                </div>
                
                <ReportCard title="Action Center" icon={<ListIcon/>}>
                    <ActionCenter ip={threatProfile.ip} profile={threatProfile} />
                </ReportCard>
            </div>
        )}

        {!isLoading && !threatProfile && !error && (
            <div className="text-center p-8 bg-gray-800/50 rounded-lg">
                <h2 className="text-2xl font-semibold text-white">Welcome to TICE</h2>
                <p className="text-gray-400 mt-2">Enter an IP address to begin a comprehensive threat analysis with Google Gemini.</p>
            </div>
        )}
      </main>
    </div>
  );
}

export default App;
