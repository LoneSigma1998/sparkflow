import {lazy, Suspense, useState} from 'react';

const Monaco = lazy(async () => {
  const [{default: Editor, loader}, monaco] = await Promise.all([
    import('@monaco-editor/react'),
    import('monaco-editor'),
  ]);
  loader.config({monaco});
  return {default: Editor};
});

export function MonacoCodeEditor({value, onChange, language = 'toml', ariaLabel = 'source editor'}: {value: string; onChange: (value: string) => void; language?: string; ariaLabel?: string}) {
  const [enabled, setEnabled] = useState(false);
  if (!enabled) return <div className="editor-fallback"><textarea aria-label={ariaLabel} className="sf-textarea source-editor" value={value} onChange={event => onChange(event.target.value)} spellCheck={false}/><button className="sf-button" onClick={() => setEnabled(true)}>Load Monaco editor</button></div>;
  return <Suspense fallback={<textarea aria-label={ariaLabel} className="sf-textarea source-editor" value={value} onChange={event => onChange(event.target.value)} spellCheck={false}/>}><Monaco height="100%" language={language} value={value} onChange={next => onChange(next ?? '')} theme="vs" options={{minimap: {enabled: false}, fontSize: 11, lineNumbers: 'on', wordWrap: 'on', padding: {top: 10}}}/></Suspense>;
}
