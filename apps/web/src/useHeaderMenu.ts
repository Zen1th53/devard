import {useEffect,useRef,type KeyboardEvent,type SyntheticEvent} from 'react';
import {useLocation} from 'react-router-dom';

/** Shared dismissal and exclusive-open behavior for header popovers. */
export function useHeaderMenu(){
 const ref=useRef<HTMLDetailsElement>(null);const location=useLocation();
 useEffect(()=>{if(ref.current)ref.current.open=false;},[location.pathname,location.search,location.hash]);
 useEffect(()=>{
  const close=(event:PointerEvent)=>{if(ref.current&&!ref.current.contains(event.target as Node))ref.current.open=false;};
  document.addEventListener('pointerdown',close);return()=>document.removeEventListener('pointerdown',close);
 },[]);
 return {ref,onKeyDown:(event:KeyboardEvent<HTMLDetailsElement>)=>{
  if(event.key==='Escape'&&ref.current){ref.current.open=false;ref.current.querySelector('summary')?.focus();}
 },onToggle:(event:SyntheticEvent<HTMLDetailsElement>)=>{
  if(event.currentTarget.open)event.currentTarget.closest('header')?.querySelectorAll<HTMLDetailsElement>('details[open]').forEach(other=>{if(other!==event.currentTarget)other.open=false;});
 }};
}
