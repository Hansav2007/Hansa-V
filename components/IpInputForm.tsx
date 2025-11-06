
import React from 'react';

interface IpInputFormProps {
  ipAddress: string;
  setIpAddress: (ip: string) => void;
  onAnalyze: (ip: string) => void;
  isLoading: boolean;
}

const IpInputForm: React.FC<IpInputFormProps> = ({ ipAddress, setIpAddress, onAnalyze, isLoading }) => {
  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (ipAddress.trim()) {
      onAnalyze(ipAddress.trim());
    }
  };

  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow-lg">
      <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row items-center gap-4">
        <label htmlFor="ip-address" className="sr-only">IP Address</label>
        <input
          id="ip-address"
          type="text"
          value={ipAddress}
          onChange={(e) => setIpAddress(e.target.value)}
          placeholder="Enter IP Address (e.g., 8.8.8.8)"
          className="w-full sm:flex-grow bg-gray-900 text-gray-200 border-2 border-gray-700 rounded-md px-4 py-3 focus:outline-none focus:ring-2 focus:ring-brand-blue focus:border-transparent transition"
          disabled={isLoading}
        />
        <button
          type="submit"
          className="w-full sm:w-auto bg-brand-blue hover:bg-brand-blue-dark text-white font-bold py-3 px-6 rounded-md transition duration-300 ease-in-out transform hover:scale-105 disabled:bg-gray-700 disabled:cursor-not-allowed disabled:transform-none"
          disabled={isLoading}
        >
          {isLoading ? 'Analyzing...' : 'Analyze'}
        </button>
      </form>
    </div>
  );
};

export default IpInputForm;
