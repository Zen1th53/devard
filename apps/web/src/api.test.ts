import {describe,it,expect} from 'vitest';
import {terminal} from './api';
describe('polling lifecycle',()=>{
 it('keeps polling nonterminal execution and stops for errors/cancel/timeout',()=>{
  for(const state of ['pending','queued','running','processing'])expect(terminal(state)).toBe(false);
  for(const state of ['completed','partial','failed','cancelled','timed_out'])expect(terminal(state)).toBe(true);
 });
});
