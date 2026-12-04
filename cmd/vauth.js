#!/usr/bin/env node
'use strict';

const cnyks  = require('cnyks/lib/bundle');
const Vvauth = require('../index');
const {args, dict} = require('nyks/process/parseArgs')();
const command = args.shift();
const options = command ? [`--ir://run=${command}`] : [];
if(command === 'env' && !dict['ir://json'])
  options.push('--ir://raw');

if(command === 'logout') {
  try {
    if(args.length || Object.keys(dict).length)
      throw new Error('logout takes no arguments');
    const VauthLogin = require('vauth-login');
    new VauthLogin().Logout();
  } catch(err) {
    console.error(err.message || err);
    process.exitCode = 1;
  }
} else if(command === 'env' && (dict.source || dict.ping)) {
  (async () => {
    try {
      if(dict.ping) {
        if(dict.renew || dict.gitlab)
          throw new Error('--ping cannot be combined with --renew or --gitlab');
        await new Vvauth().Ping();
      } else {
        await new Vvauth().Env(dict.source, dict.renew, dict.gitlab);
      }
    } catch(err) {
      // Fail the sourced helper, not the shell that called it.
      if(dict.source) process.stdout.write('return 1\n');
      console.error(err, err && err.stack || '');
      process.exitCode = 1;
    }
  })();
} else {
  cnyks(Vvauth, 'vauth', options);
}
