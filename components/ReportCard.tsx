import React, { useState } from 'react';
import { ChevronDownIcon, ChevronUpIcon } from './Icons';

interface ReportCardProps {
  title: string;
  icon?: React.ReactNode;
  children: React.ReactNode;
  isCollapsible?: boolean;
  isInitiallyOpen?: boolean;
}

const ReportCard: React.FC<ReportCardProps> = ({ title, icon, children, isCollapsible = false, isInitiallyOpen = true }) => {
  const [isOpen, setIsOpen] = useState(isInitiallyOpen);

  const handleToggle = () => {
    if (isCollapsible) {
      setIsOpen(!isOpen);
    }
  };

  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow-lg h-full border border-gray-700/50 hover:border-brand-blue/50 transition-colors duration-300">
      <div 
        className={`flex items-center justify-between ${isCollapsible ? 'cursor-pointer' : ''}`}
        onClick={handleToggle}
        role={isCollapsible ? 'button' : undefined}
        aria-expanded={isOpen}
      >
        <div className="flex items-center">
          {icon && <div className="text-brand-blue mr-3">{icon}</div>}
          <h3 className="text-xl font-bold text-gray-200">{title}</h3>
        </div>
        {isCollapsible && (
          <div className="text-gray-400">
            {isOpen ? <ChevronUpIcon /> : <ChevronDownIcon />}
          </div>
        )}
      </div>
      {(!isCollapsible || isOpen) && <div>{children}</div>}
    </div>
  );
};

export default ReportCard;