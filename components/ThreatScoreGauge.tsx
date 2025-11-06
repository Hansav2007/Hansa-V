import React from 'react';
import { RadialBarChart, RadialBar, ResponsiveContainer, PolarAngleAxis } from 'recharts';

interface ThreatScoreGaugeProps {
  score: number;
}

const ThreatScoreGauge: React.FC<ThreatScoreGaugeProps> = ({ score }) => {
  const getScoreInfo = (value: number) => {
    if (value >= 70) return { text: 'Highly Malicious', color: '#ef4444' }; // red-500
    if (value >= 40) return { text: 'Suspicious', color: '#f59e0b' }; // amber-500
    return { text: 'Likely Benign', color: '#22c55e' }; // green-500
  };

  const scoreInfo = getScoreInfo(score);
  const data = [{ name: 'score', value: score, fill: scoreInfo.color }];

  return (
    <div style={{ width: '100%', height: 250 }} className="relative">
      <ResponsiveContainer>
        <RadialBarChart
          innerRadius="70%"
          outerRadius="100%"
          data={data}
          startAngle={180}
          endAngle={0}
          barSize={20}
        >
          <PolarAngleAxis
            type="number"
            domain={[0, 100]}
            angleAxisId={0}
            tick={false}
          />
          <RadialBar
            background={{ fill: '#334155' }}
            dataKey="value"
            cornerRadius={10}
            angleAxisId={0}
          />
        </RadialBarChart>
      </ResponsiveContainer>
       <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/4 text-center">
        <span className="text-5xl font-bold" style={{ color: scoreInfo.color }}>
          {score}
        </span>
        <p className="text-gray-400 font-semibold mt-1">Threat Score</p>
        <p className="font-bold text-lg" style={{ color: scoreInfo.color }}>
          {scoreInfo.text}
        </p>
      </div>
    </div>
  );
};

export default ThreatScoreGauge;