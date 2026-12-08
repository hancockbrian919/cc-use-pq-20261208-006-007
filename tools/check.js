import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
const cli=spawnSync(process.execPath,['--check','cli.js'],{stdio:'inherit'});
if(cli.status!==0) process.exit(cli.status??1);
for(const directory of ['ledger','partners','witness','clients','tools','test']) {
  for(const file of readdirSync(directory)) {
    if(!file.endsWith('.js')) continue;
    const result=spawnSync(process.execPath,['--check',join(directory,file)],{stdio:'inherit'});
    if(result.error) throw result.error;
    if(result.status!==0) process.exit(result.status??1);
  }
}
