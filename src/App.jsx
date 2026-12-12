import ActiveDirectory from './components/ActiveDirectory';
import ProtocolLab from './components/ProtocolLab';
import CommandGrid from './components/CommandGrid';
import { searchLibrary, readIds, toggleId, recentIds } from './utils/library';
import Toolbox from './components/Toolbox';
import { useState, useMemo, useEffect } from 'react';
import { Header, OSTabs, Sidebar, MainContent } from './components';
import {
  allCommands,
  CATEGORIES,
  getSubcategoriesForCategory
} from './data';

function App() {
  const [page, setPage] = useState('library');
  // State
  const [selectedOS, setSelectedOS] = useState('windows');
  const [selectedCategory, setSelectedCategory] = useState('awareness');
  const [selectedSubcategory, setSelectedSubcategory] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);

  const [saved, setSaved] = useState(() => readIds({getItem: key => window.localStorage.getItem(key)}, 'fhb.saved'));
  const [recent, setRecent] = useState(() => readIds({getItem: key => window.localStorage.getItem(key)}, 'fhb.recent'));
  const [storageError, setStorageError] = useState(false);
  useEffect(() => {
    try { localStorage.setItem('fhb.saved', JSON.stringify(saved)); localStorage.setItem('fhb.recent', JSON.stringify(recent)); }
    catch { setStorageError(true); }
  }, [saved, recent]);
  const cardProps = { saved, onSave: id => setSaved(ids => toggleId(ids, id)), onView: id => setRecent(ids => recentIds(ids, id)) };
  const filteredCommands = useMemo(() => allCommands.filter(cmd => cmd.os === selectedOS && cmd.category === selectedCategory && (!selectedSubcategory || cmd.subcategory === selectedSubcategory)), [selectedOS, selectedCategory, selectedSubcategory]);
  const categoryCounts = useMemo(() => Object.fromEntries(Object.keys(CATEGORIES).map(category => [category, allCommands.filter(cmd => cmd.os === selectedOS && cmd.category === category).length])), [selectedOS]);
  const availableSubcategories = useMemo(() => getSubcategoriesForCategory(selectedOS, selectedCategory), [selectedOS, selectedCategory]);
  const subcategoryCounts = useMemo(() => Object.fromEntries(availableSubcategories.map(sub => [sub, allCommands.filter(cmd => cmd.os === selectedOS && cmd.category === selectedCategory && cmd.subcategory === sub).length])), [selectedOS, selectedCategory, availableSubcategories]);
  const searching = Boolean(searchQuery.trim());
  const results = useMemo(() => searchLibrary(allCommands, searchQuery), [searchQuery]);
  const collection = (page === 'saved' ? saved : recent).map(id => allCommands.find(cmd => cmd.id === id)).filter(Boolean);

  // Handlers
  const handleOSChange = (os) => {
    setSelectedOS(os);
    setSelectedSubcategory(null); // Reset subcategory when OS changes
  };

  const handleCategoryChange = (category) => {
    setSelectedCategory(category);
    setSelectedSubcategory(null); // Reset subcategory when category changes
  };

  const handleSearchChange = (query) => {
    setSearchQuery(query);
    if (query.trim()) setPage('library');
  };

  return (
    <div className="min-h-screen bg-gray-900 text-gray-100 flex flex-col">
      {/* Header */}
      <Header
        searchQuery={searchQuery}
        onSearchChange={handleSearchChange}
      />

      <nav aria-label="Workspace" className="flex flex-wrap gap-1 px-4 bg-gray-800 border-b border-gray-700">
        {Object.entries({library:'Reference library', toolbox:'Learning toolbox', protocols:'Protocol lab', ad:'AD academy', saved:'Bookmarks', recent:'Recent'}).map(([item,label]) => <button key={item} aria-pressed={page===item && !searching} onClick={()=>{setPage(item);setSearchQuery('');}} className={`px-4 py-3 text-sm font-medium rounded-t-lg border-b-2 ${page===item && !searching?'bg-gray-900 text-gray-100 border-blue-500':'text-gray-400 hover:text-gray-200 border-transparent'}`}>{label}</button>)}
      </nav>
      {storageError && <p role="status" className="px-4 py-2 text-gray-300">Local storage unavailable; changes last for this session only.</p>}
      {searching || page==='saved' || page==='recent' ? <main className="flex-1 p-4 lg:p-6">
        <h2 className="text-2xl font-bold mb-2">{searching?'Global search':page==='saved'?'Bookmarks':'Recently viewed'}</h2>
        <p className="text-gray-400 mb-4" role="status">{searching?`${results.length} results across Windows and Linux`:page==='saved'?'Saved references on this browser.':'References you opened or copied.'}</p>
        {!searching && collection.length===0 ? <p className="text-gray-400">No references yet.</p> : <CommandGrid commands={searching?results:collection} searchQuery={searching?searchQuery:''} {...cardProps}/>}
        {!searching && page==='recent' && recent.length>0 && <button className="mt-4 px-3 py-2 bg-gray-700 rounded" onClick={()=>setRecent([])}>Clear history</button>}
      </main> : page==='toolbox' ? <Toolbox/> : page==='protocols' ? <ProtocolLab/> : page==='ad' ? <ActiveDirectory/> : <>
      {/* OS Tabs */}
      <OSTabs
        selectedOS={selectedOS}
        onSelectOS={handleOSChange}
      />

      {/* Main Layout */}
      <div className="flex flex-1 overflow-hidden">
        {/* Sidebar */}
        <Sidebar
          selectedOS={selectedOS}
          selectedCategory={selectedCategory}
          onSelectCategory={handleCategoryChange}
          categoryCounts={categoryCounts}
          isMobileOpen={isMobileSidebarOpen}
          onCloseMobile={() => setIsMobileSidebarOpen(false)}
        />

        {/* Main Content */}
        <MainContent
          selectedCategory={selectedCategory}
          selectedSubcategory={selectedSubcategory}
          onSelectSubcategory={setSelectedSubcategory}
          subcategories={availableSubcategories}
          subcategoryCounts={subcategoryCounts}
          commands={filteredCommands}
          {...cardProps}
          searchQuery={searchQuery}
          onOpenMobileSidebar={() => setIsMobileSidebarOpen(true)}
        />
      </div>
      </> }
    </div>
  );
}

export default App;
