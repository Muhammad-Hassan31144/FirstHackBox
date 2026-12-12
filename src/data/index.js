import { consolidated } from "./consolidated.js";
import { nativeCandidates } from "./native.js";
import { sourceAdditions } from "./source-additions.js";
import { documented } from "./documented.js";
import { expanded } from "./expanded.js";
import { windowsCommands } from './windows-commands.js';
import { linuxCommands } from './linux-commands.js';
import { windowsLoggingCommands, linuxLoggingCommands } from './logging-evasion-commands.js';
import { CATEGORIES, SUBCATEGORIES, SUBCATEGORY_LABELS } from './categories.js';

// Merge all Windows commands (including logging evasion)
export const allWindowsCommands = [...windowsCommands, ...windowsLoggingCommands];

// Merge all Linux commands (including logging evasion)
export const allLinuxCommands = [...linuxCommands, ...linuxLoggingCommands];

export { CATEGORIES, SUBCATEGORIES, SUBCATEGORY_LABELS };

// Export original arrays for reference
export { windowsCommands, linuxCommands, windowsLoggingCommands, linuxLoggingCommands };

const legacy = [...allWindowsCommands, ...allLinuxCommands, ...expanded, ...documented, ...sourceAdditions];

// Keep stable IDs and cross-category references for saved collections.
export const allCommands = [...legacy.map(e => {
  if (e.id === 'win-aware-003') return {...e, command:'(Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain', notes:'Modern CIM replacement for Get-WmiObject.', source:'https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance'};
  if (/Win32_Product|wmic product/i.test(e.command)) return {...e, notes:'Legacy inventory method: Win32_Product can trigger MSI consistency checks and repairs. Prefer installed-app inventory via supported management interfaces.'};
  if (/\bwmic\b|Get-WmiObject/i.test(e.command)) return {...e, notes:[e.notes,'Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.'].filter(Boolean).join(' ')};
  return e;
}), ...nativeCandidates.filter(n => !legacy.some(e => e.os === n.os && e.command === n.command))];

// Append only new references, preserving stable existing IDs.
for (const entry of consolidated) {
  if (!allCommands.some(e => e.id === entry.id || (e.os === entry.os && e.command === entry.command))) allCommands.push(entry);
}

// Helper function to get commands by OS
export const getCommandsByOS = (os) => {
  return allCommands.filter(cmd => cmd.os === os);
};

// Helper function to get commands by category
export const getCommandsByCategory = (os, category) => {
  return allCommands.filter(cmd => cmd.os === os && cmd.category === category);
};

// Helper function to get available subcategories for a category
export const getSubcategoriesForCategory = (os, category) => {
  const commands = getCommandsByCategory(os, category);
  const subcategories = [...new Set(commands.map(cmd => cmd.subcategory))];
  return subcategories;
};

// Helper function to count commands per category
export const getCategoryCount = (os, category) => {
  return getCommandsByCategory(os, category).length;
};
