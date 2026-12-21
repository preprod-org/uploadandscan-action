const core = require('@actions/core');
const appConfig = require('../app-cofig.js');
const { getVeracodeApplicationForPolicyScan, getVeracodeSandboxIDFromProfile, createSandboxRequest, getVeracodeApplicationScanStatus, getVeracodeApplicationFindings
} = require('./application-service.js');
const { downloadJar, runCommandWithOutput } = require('../api/java-wrapper.js');
const fs = require('fs');
const util = require('util');
const { exec, execFileSync, execSync , spawn} = require('child_process');
const execPromise = util.promisify(exec);
const axios = require('axios');

const { calculateAuthorizationHeader } = require('../api/veracode-hmac.js');

const SCAN_TIME_OUT = 8;
const POLICY_EVALUATION_FAILED = 9;

async function executeStaticScans(vid, vkey, appname, policy, teams, createprofile, gitRepositoryUrl, sandboxname, version, filepath, responseCode, createsandbox, failbuild, debug) {
  core.info(`Getting Veracode Application for Policy Scan:: ${appname}`)
  const veracodeApp = await getVeracodeApplicationForPolicyScan(vid, vkey, appname, policy, teams, createprofile, gitRepositoryUrl, debug);
  if (veracodeApp.appId === -1) {
    core.setFailed(`Veracode application profile Not Found. Please create a profile on Veracode Platform, \
      or set "createprofile" to "true" in the pipeline configuration to automatically create profile.`);
    return;
  }
  core.info(`Veracode App Id:: ${veracodeApp.appId}`);
  core.info(`Veracode App Guid:: ${veracodeApp.appGuid}`);

  const jarName = await downloadJar();
  let sandboxID;
  let sandboxGUID;
  const buildId = version;

  const stat = util.promisify(fs.stat);
  const stats = await stat(filepath);

  if (stats.isFile()) {
    console.log(`${filepath} is a file.`);
  } else if (stats.isDirectory()) {
    console.log(`${filepath} is a directory.`);
  }

  try {
    if (sandboxname !== '') {
      core.info(`Running a Sandbox Scan: '${sandboxname}' on applicaiton: '${appname}'`);
      const sandboxes = await getVeracodeSandboxIDFromProfile(vid, vkey, veracodeApp.appGuid, debug);

      core.info('Finding Sandbox ID & GUID');
      if (!sandboxes || !sandboxes.page) {
        throw new Error(`Unable to retrieve sandboxes for application '${appname}'. Response: ${JSON.stringify(sandboxes)}`);
      }
      if (sandboxes.page.total_elements !== 0) {
        for (let i = 0; i < sandboxes._embedded.sandboxes.length; i++) {
          if (sandboxes._embedded.sandboxes[i].name.toLowerCase() === sandboxname.toLowerCase()) {
            sandboxID = sandboxes._embedded.sandboxes[i].id;
            sandboxGUID = sandboxes._embedded.sandboxes[i].guid
          }
          else {
            core.info(`Not the sandbox (${sandboxes._embedded.sandboxes[i].name}) we are looking for (${sandboxname})`);
          }
        }
      }
      if (sandboxID == undefined && createsandbox == 'true') {
        // UploadAndScanByAppId is invoked with -createsandbox true, so the Java wrapper creates
        // the sandbox itself and reports platform errors (e.g. sandbox limit reached) directly.
        const existingCount = sandboxes && sandboxes._embedded && Array.isArray(sandboxes._embedded.sandboxes)
          ? sandboxes._embedded.sandboxes.length : 0;
        core.info(`Sandbox '${sandboxname}' not found (application has ${existingCount} sandbox(es)). It will be created by the Veracode upload and scan.`);

        await executeSandboxScan(vid, vkey, veracodeApp, jarName, version, filepath, responseCode, sandboxID, sandboxGUID, sandboxname, debug)
        core.info(`Veracode Sandbox Scan Created, Build Id: ${version}`);
        core.info('Static Scan Submitted, please check Veracode Platform for results');
        return;
      }
      else if (sandboxID == undefined && createsandbox == 'false') {
        core.setFailed(`Sandbox Not Found. Please create a sandbox on Veracode Platform, \
            or set "createsandbox" to "true" in the pipeline configuration to automatically create sandbox.`);
        return;
      }
      else {
        core.info(`Sandbox Found: ${sandboxID} - ${sandboxGUID}`);
        await executeSandboxScan(vid, vkey, veracodeApp, jarName, version, filepath, responseCode, sandboxID, sandboxGUID, sandboxname, debug)
        core.info(`Veracode Sandbox Scan Created, Build Id: ${version}`);
        core.info("Static Scan Submitted, please check Veracode Platform for results");
        return;
      }
    }
    else {
      core.info(`Running a Policy Scan: ${appname}`);
      await updateJarWithCustomRegions(jarName, debug);
      //comand for policy scan 
      core.info(`Veracode Policy Scan Created, Build Id: ${version}`);
      await executePolicyScan(vid, vkey, veracodeApp, jarName, version, filepath, responseCode, failbuild, debug)
    }
  } catch (error) {
    if (debug && error && error.stack)
      core.debug(error.stack);
    core.setFailed(`Failed to create Veracode Scan: ${error && error.message ? error.message : error}`);
    return;
  }

}

async function updateJarWithCustomRegions(jarName, debug) {
  const TEMP_DIR = 'java-wrapper-jar-temp';
  const REGIONS_FILE = 'veracode.regions.json';

  const newRegions = [
    {
      "name": "103stage",
      "idPrefix": "vera01fi",
      "keyPrefix": "vera01fs",
      "xmlApiHost": "analysiscenter-stage-103.stage.veracode.io",
      "restApiHost": "api-agora-stage-103.stage.veracode.io",
      "isDefault": true
    },
    {
      "name": "107stage",
      "idPrefix": "vera01fi",
      "keyPrefix": "vera01fs",
      "xmlApiHost": "analysiscenter-stage-107.stage.veracode.io",
      "restApiHost": "api-agora-stage-107.stage.veracode.io",
      "isDefault": false
    },
    {
      "name": "132stage",
      "idPrefix": "vera01fi",
      "keyPrefix": "vera01fs",
      "xmlApiHost": "analysiscenter-stage-132.stage.veracode.io",
      "restApiHost": "api-agora-stage-107.stage.veracode.io",
      "isDefault": false
    }
  ];

  try {
    if (debug) {
      core.debug('Updating JAR with custom regions...');
    }

    // Create temp directory
    if (fs.existsSync(TEMP_DIR)) {
      fs.rmSync(TEMP_DIR, { recursive: true, force: true });
    }
    fs.mkdirSync(TEMP_DIR);

    // Extract JAR
    execSync(`cd ${TEMP_DIR} && jar xf ../${jarName}`, { stdio: debug ? 'inherit' : 'pipe' });

    // Read and update regions
    const regionsPath = `${TEMP_DIR}/${REGIONS_FILE}`;
    if (fs.existsSync(regionsPath)) {
      const regionsContent = fs.readFileSync(regionsPath, 'utf8');
      const regionsObj = JSON.parse(regionsContent);
      regionsObj.regions[0].isDefault = false; // Set existing default region to false
      let regions = regionsObj.regions;
      // Check if regions already exist
      const exists103 = regions.some(r => r.name === '103stage');
      const exists107 = regions.some(r => r.name === '107stage');
      const exists132 = regions.some(r => r.name === '132stage');

      if (!exists103 || !exists107 || !exists132) {
        if (!exists103) {
          regions.push(newRegions[0]);
          core.info('Added 103stage region to JAR');
        }
        if (!exists107) {
          regions.push(newRegions[1]);
          core.info('Added 107stage region to JAR');
        }
        if (!exists132) {
          regions.push(newRegions[2]);
          core.info('Added 132stage region to JAR');
        }

        // Write updated regions
        core.info(JSON.stringify(regionsObj, null, 2));
        fs.writeFileSync(regionsPath, JSON.stringify(regionsObj, null, 2), 'utf8');

        // Backup and repackage JAR
        const backupJar = `${jarName}.backup`;
        if (fs.existsSync(jarName)) {
          fs.copyFileSync(jarName, backupJar);
        }

        execSync(`cp ${TEMP_DIR}/${REGIONS_FILE} ${REGIONS_FILE}  && jar uf ${jarName} ${REGIONS_FILE}`, { stdio: debug ? 'inherit' : 'pipe' });
        core.info('JAR updated with custom regions');
      } else {
        if (debug) {
          core.debug('Custom regions already exist in JAR');
        }
      }
    } else {
      core.warning(`${REGIONS_FILE} not found in JAR, skipping region update`);
    }

    // Cleanup
    if (fs.existsSync(TEMP_DIR)) {
      fs.rmSync(TEMP_DIR, { recursive: true, force: true });
      fs.rmSync(REGIONS_FILE, { recursive: true, force: true });
    }
  } catch (error) {
    core.warning(`Failed to update JAR with custom regions: ${error.message}`);
    // Cleanup on error
    if (fs.existsSync(TEMP_DIR)) {
      fs.rmSync(TEMP_DIR, { recursive: true, force: true });
      fs.rmSync(REGIONS_FILE, { recursive: true, force: true });
    }
  }
}

async function executePolicyScan(vid, vkey, veracodeApp, jarName, version, filepath, responseCode, failbuild, debug) {
  const debugFlag = debug ? '-debug' : '';
  if (debug)
    core.debug(`Module: workflow-service, function: executePolicyScan. Application: ${veracodeApp.appId}`);

  const args = [
    '-jar', jarName,
    '-action', 'UploadAndScanByAppId',
    '-vid', vid,
    '-vkey', vkey,
    '-appid', veracodeApp.appId.toString(),
    '-filepath', filepath,
    '-version', version,
    '-scanpollinginterval', '30',
    '-autoscan', 'true',
    '-scanallnonfataltoplevelmodules', 'true',
    '-includenewmodules', 'true',
    '-scantimeout', '6000',
    '-deleteincompletescan', '2'
  ];

  if (debugFlag) args.push(debugFlag);

  core.info(`Command to execute the policy scan : java ${args.join(' ')}`);

  let stdout = '';
  let stderr = '';
  let scan_id = '';
  let sandboxID;
  let sandboxGUID;

  return new Promise((resolve) => {
    const child = spawn('java', args);

    child.stdout.on('data', (data) => {
      const output = data.toString();
      stdout += output;
      core.info(output);
    });

    child.stderr.on('data', (data) => {
      const output = data.toString();
      stderr += output;
      core.info(output);
    });

    // Without this handler a spawn failure (e.g. java not found) would never resolve the promise.
    child.on('error', (err) => {
      core.setFailed(`Failed to run Veracode Policy Scan: unable to start the Veracode Java wrapper: ${err.message}`);
      resolve(responseCode);
    });

    child.on('close', async (code) => {
      if (debug)
        core.debug(`Jar process closed with exit code: ${code}`);

      // Only short-circuit when the wrapper failed BEFORE a scan was submitted
      // (argument / API / CSV errors). Exit code 4 (Did Not Pass Policy) and failures
      // after submission keep the existing flow so policy evaluation behaves as before.
      const scanSubmitted = stdout.includes('The analysis id of the new analysis is "');
      if (code !== null && code !== 0) {
        const { summary, apiMessages } = describeWrapperFailure(stdout, stderr, code);
        if (!scanSubmitted && code !== 4) {
          annotateApiMessages(apiMessages, 'error');
          core.setFailed(`Failed to run Veracode Policy Scan: ${summary}`);
          resolve(responseCode);
          return;
        }
        annotateApiMessages(apiMessages, 'warning');
      }

      if (stdout) {
        try {
          scan_id = extractValue(
              stdout,
              'The analysis id of the new analysis is "',
              '"'
          );
          core.info("Waiting for Scan Results...");
          const output1 = await checkPolicyScanStatus(
              vid,
              vkey,
              veracodeApp,
              scan_id,
              failbuild
          );

          if (debug)
            core.debug(`scan status: ${output1}`);
        } catch (error) {
          core.setFailed(`Error processing scan results: ${error.message}`);
        }
      } else {
        core.info("No information from Policy scan could be captured!");
      }

      try {
        await getVeracodeApplicationFindings(
            vid,
            vkey,
            veracodeApp,
            version,
            sandboxID,
            sandboxGUID
        );
      } catch (error) {
        core.debug(`Error fetching findings: ${error.message}`);
      }

      resolve(responseCode);
    });
  });
}


function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

 function extractValue(source,prefix, terminator){
    let start = source.search(prefix);
    let sub1 = source.substring(start + prefix.length);
    let end = sub1.search(terminator);
    return sub1.substring(0, end);
}
async function getPolicyScanStatus(veracodeApiId, veracodeApiSecret, appGuid, buildId) {
  let resource = {
      resourceUri: `${appConfig().applicationUri}/${appGuid}`,
      queryAttribute: '',
      queryValue: ''
  };
  const response = await getResourceByAttribute(veracodeApiId, veracodeApiSecret, resource);
  const scans = response.scans;
  for (let i = 0; i < scans.length; i++) {
      const scanUrl = scans[i].scan_url;
      const scanId = scanUrl.split(':')[3];
      if (scanId === buildId) {
          console.log(`Scan Status of buildId ${buildId} is : ${scans[i].status}`);
          return {
              'status': scans[i].status,
              'passFail': response.profile.policies[0].policy_compliance_status,
              'scanUpdateDate': scans[i].modified_date,
              'lastPolicyScanData': response.last_policy_compliance_check_date
          };
      }
  }
  return {
      'status': 'not found',
      'passFail': 'not found'
  };
}

async function checkPolicyScanStatus(
  vid,
  vkey,
  veracodeApp,
  scan_id,
  failbuild
) {
  let endTime = new Date(
    new Date().getTime() + appConfig().scanStatusApiTimeout
  );
  let responseCode = 0;
  let moduleSelectionCount = 0;
  let moduleSelectionStartTime = new Date();
  while (true) {
    await sleep(appConfig().pollingInterval);
    core.info("Checking Scan Results...");
    const statusUpdate = await getPolicyScanStatus(
      vid,
      vkey,
      veracodeApp.appGuid,
      scan_id
    );
    core.info(`Scan Status: ${JSON.stringify(statusUpdate)}`);
    if (
      statusUpdate.status === "MODULE_SELECTION_REQUIRED" ||
      statusUpdate.status === "PRE-SCAN_SUCCESS"
    ) {
      moduleSelectionCount++;
      if (moduleSelectionCount === 1) moduleSelectionStartTime = new Date();
      if (
        new Date() - moduleSelectionStartTime >
        appConfig().moduleSelectionTimeout
      ) {
        core.setFailed(
          "Veracode Policy Scan Exited: Module Selection Timeout Exceeded. " +
            "Please review the scan on Veracode Platform." +
            `https://analysiscenter.veracode.com/auth/index.jsp#HomeAppProfile:${veracodeApp.oid}:${veracodeApp.appId}`
        );
        responseCode = SCAN_TIME_OUT;
        return responseCode;
      }
    }
    if (
      (statusUpdate.status === "PUBLISHED" ||
        statusUpdate.status == "RESULTS_READY") &&
      statusUpdate.scanUpdateDate
    ) {
      const scanDate = new Date(statusUpdate.scanUpdateDate);
      const policyScanDate = new Date(statusUpdate.lastPolicyScanData);
      if (!policyScanDate || scanDate < policyScanDate) {
        if (
          (statusUpdate.passFail === "DID_NOT_PASS" ||
            statusUpdate.passFail == "CONDITIONAL_PASS") &&
          failbuild.toLowerCase() === "true"
        ) {
          core.setFailed("Policy Violation: Veracode Policy Scan Failed");
          responseCode = POLICY_EVALUATION_FAILED;
        } else core.info(`Policy Evaluation: ${statusUpdate.passFail}`);
        break;
      } else {
        core.info(`Policy Evaluation: ${statusUpdate.passFail}`);
      }
    }

    if (endTime < new Date()) {
      core.setFailed(`Veracode Policy Scan Exited: Scan Timeout Exceeded`);
      responseCode = SCAN_TIME_OUT;
      return responseCode;
    }
  }

  return responseCode;
}


async function getResourceByAttribute(veracodeApiId, veracodeApiSecret, resource){
  const resourceUri = resource.resourceUri;
  const queryAttribute = resource.queryAttribute1;
  const queryValue = resource.queryValue1;
  const queryAttribute2 = resource.queryAttribute2;
  const queryValue2 = resource.queryValue2;
  var urlQueryParams = queryAttribute !== '' ? `?${queryAttribute}=${queryValue}` : '';
  if (queryAttribute2) {
      urlQueryParams = urlQueryParams + `&${queryAttribute2}=${queryValue2}`;
  }
  let host = appConfig().us;
  if (veracodeApiId.startsWith('vera01ei-')) {
      host = appConfig().eu;
      veracodeApiId = veracodeApiId.split('-')[1] || '';
      veracodeApiSecret = veracodeApiSecret.split('-')[1] || '';
  }
  const headers = {
      'Authorization': calculateAuthorizationHeader(veracodeApiId, veracodeApiSecret, host, resourceUri, urlQueryParams, 'GET')
  };
  const appUrl = `https://${host}${resourceUri}${urlQueryParams}`;
  try {
      const response = await axios.get(appUrl, { headers });
      return response.data;
  } catch (error) {
      console.log(`error while calling api with resource : ${JSON.stringify(resource)}: ${error}`);
  }
}

async function executeSandboxScan(vid, vkey, veracodeApp, jarName, version, filepath, responseCode, sandboxID, sandboxGUID, sandboxname, debug) {
  const createSandboxCommand = 'java' ;
  const createSandboxArgumnets = [
         '-jar', `${jarName}`,
         '-action', 'UploadAndScanByAppId',
         '-vid', `${vid}`,
         '-vkey', `${vkey}`,
         '-appid', `${veracodeApp.appId}`,
         '-filepath', `${filepath}`, 
         '-version', `${version}`, 
         '-scanpollinginterval', '30', 
         '-autoscan', 'true',
         '-createsandbox', 'true',
         '-sandboxname', `${sandboxname}`,
         '-scanallnonfataltoplevelmodules', 'true', 
         '-includenewmodules', 'true', 
         '-deleteincompletescan', '2'
        ];
  if (debug) {
    createSandboxArgumnets.push('-debug');
    core.debug(`Module: workflow-service, function: executeSandboxScan. Action:UploadAndScanByAppId. Application: ${veracodeApp.appId}`);
  }
  const { code, stdout, stderr } = await runCommandWithOutput(createSandboxCommand, createSandboxArgumnets);
  if (code !== 0) {
    const { summary, apiMessages } = describeWrapperFailure(stdout, stderr, code, sandboxname);
    annotateApiMessages(apiMessages, 'error');
    throw new Error(summary);
  }
  return;
}

// The Veracode XML API returns these as <error> elements; surface them as annotations.
function annotateApiMessages(apiMessages, level) {
  for (const msg of apiMessages) {
    if (level === 'warning')
      core.warning(msg, { title: 'Veracode API message' });
    else
      core.error(msg, { title: 'Veracode API error' });
  }
}

// Java API wrapper exit codes (com.veracode.apiwrapper.cli.VeracodeCommand$ReturnCode).
const WRAPPER_RETURN_CODES = {
  0: 'Success',
  1: 'Argument Input Error - invalid or missing wrapper parameters',
  2: 'API Error - the Veracode platform rejected the request',
  3: 'CSV File Input Error',
  4: 'Did Not Pass Policy',
};

// Build a user friendly error message from the Java API wrapper output.
function describeWrapperFailure(stdout, stderr, code, sandboxname) {
  const combined = `${stdout || ''}\n${stderr || ''}`;
  // Strip the wrapper's "[yyyy.MM.dd HH:mm:ss.SSS] " timestamp prefix and drop noise.
  const lines = combined
    .split(/\r?\n/)
    .map(l => l.replace(/^\s*\[\d{4}\.\d{2}\.\d{2} [\d:.]+\]\s?/, '').trim())
    .filter(l => l && !/^SLF4J:/.test(l));

  // The wrapper reports platform errors as:
  //   * Action "UploadAndScanByAppId" returned the following message:
  //   * <message line(s)>
  const apiMessages = [];
  const startIdx = lines.findIndex(l => /returned the following message:?$/i.test(l));
  if (startIdx !== -1) {
    for (let i = startIdx + 1; i < lines.length && lines[i].startsWith('*'); i++) {
      const msg = lines[i].replace(/^\*\s*/, '').trim();
      if (msg) apiMessages.push(msg);
    }
  }

  const codeMeaning = WRAPPER_RETURN_CODES[code] || 'Unknown error';
  const apiMessage = apiMessages.join(' ');

  // createsandbox.do: "An application can have up to N sandboxes. To create a new sandbox, you must delete one."
  const limitMatch = /can have up to (\d+) sandboxes/i.exec(apiMessage);
  if (limitMatch) {
    return {
      apiMessages,
      summary: `Sandbox limit reached: application already has the maximum of ${limitMatch[1]} sandboxes, ` +
        `so sandbox '${sandboxname}' could not be created. Delete an unused sandbox on the Veracode Platform ` +
        'or reuse an existing sandbox name, then re-run the scan.',
    };
  }

  if (apiMessage) {
    return {
      apiMessages,
      summary: `Veracode returned an error (wrapper exit code ${code}: ${codeMeaning}): ${apiMessage}`,
    };
  }

  // Fallback: surface the most relevant lines of output, excluding the wrapper's own return-code line.
  const relevant = lines.filter(l => !/^Wrapper return code/i.test(l) && !/^at\s/.test(l));
  const errorRegex = /error|exception|unable|not allowed|denied|failed|invalid|could not/i;
  const errorLines = relevant.filter(l => errorRegex.test(l));
  const detail = (errorLines.length > 0 ? errorLines : relevant.slice(-3)).slice(-3).join(' | ');
  return {
    apiMessages,
    summary: `Veracode upload and scan failed (wrapper exit code ${code}: ${codeMeaning})${detail ? `: ${detail}` : ''}`,
  };
}
 
module.exports = {executeStaticScans};