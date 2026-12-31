/// <reference lib="webworker" />
/**
 * The long run of exhibit 04, off the main thread. The page can terminate this
 * worker at any time (Stop); the run also stops itself when its time budget is
 * spent and reports itself incomplete — never as a result.
 */
import { webRandom } from '../por/params';
import { runExperiment, type ExperimentRequest } from './experiment';

self.onmessage = async (event: MessageEvent<ExperimentRequest>) => {
  try {
    const result = await runExperiment(event.data, webRandom, () => performance.now(), (done) => self.postMessage({ type: 'progress', done }));
    self.postMessage({ type: 'done', result });
  } catch (error) {
    self.postMessage({ type: 'error', message: error instanceof Error ? error.message : String(error) });
  }
};
