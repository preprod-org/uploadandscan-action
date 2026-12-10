const core = require('@actions/core');
const { getVeracodeApplicationForPolicyScan, getVeracodeSandboxIDFromProfile, createSandboxRequest, getVeracodeApplicationScanStatus, getVeracodeApplicationFindings
} = require('./services/application-service.js');
const { downloadJar } = require('./api/java-wrapper.js');
const { createSandboxBuild, createBuild, uploadFile, beginPreScan, checkPrescanSuccess, getModules, beginScan, checkScanSuccess
} = require('./services/scan-service.js');
const appConfig = require('./app-cofig.js');
const { setGlobalProxy } = require('./api/http-requests.js');
const { executeStaticScans } = require('./services/workflow-service.js');

const vid = core.getInput('vid', { required: true });
const vkey = core.getInput('vkey', { required: true });
const appname = core.getInput('appname', { required: true });
const version = core.getInput('version', { required: true });
const filepath = core.getInput('filepath', { required: true });
const createprofile = core.getInput('createprofile', { required: true });
const include = core.getInput('include', { required: false });
const policy = core.getInput('policy', { required: false });
const teams = core.getInput('teams', { required: false });
const scantimeout = core.getInput('scantimeout', { required: false });
const deleteincompletescan = core.getInput('deleteincompletescan', { required: false });
const failbuild = core.getInput('failbuild', { required: false });
const createsandbox = core.getInput('createsandbox', { required: false });
const sandboxname = core.getInput('sandboxname', { required: false });
const gitRepositoryUrl = core.getInput('gitRepositoryUrl', { required: false });
const platformType = core.getInput('platformType', { required: false });
const workflowApp = core.getInput('workflowApp', {required: false});
const debug = core.getInput('debug', {required: false});

const POLICY_EVALUATION_FAILED = 9;
const SCAN_TIME_OUT = 8;

function checkParameters() {
  if (vid === '' || vkey === '' || appname === '' || version === '' || filepath === '') {
    core.setFailed('vid, vkey, appname, version, and filepath are required');
    return false;
  }
  if (createprofile.toLowerCase() !== 'true' && createprofile.toLowerCase() !== 'false') {
    core.setFailed('createprofile must be set to true or false');
    return false;
  }
  if (isNaN(scantimeout)) {
    core.setFailed('scantimeout must be a number');
    return false;
  }
  if (failbuild.toLowerCase() !== 'true' && failbuild.toLowerCase() !== 'false') {
    core.setFailed('failbuild must be set to true or false');
    return false;
  }
  if (deleteincompletescan.toLowerCase() !== 'true' && deleteincompletescan.toLowerCase() !== 'false') {
    core.setFailed('deleteincompletescan must be set to true or false');
    return false;
  }
  return true;
}

async function run() {

  let responseCode = 0;

  if (!checkParameters())
    return;

  // set global proxy for API calls if proxy attributes are found
  const isDebug = (debug && debug==1);

  if (isDebug){
    core.info(`process.env.http_proxy - ${process.env.http_proxy }`);
    core.info(`process.env.HTTP_PROXY - ${process.env.HTTP_PROXY }`);
    core.info(`process.env.https_proxy - ${process.env.https_proxy }`);
    core.info(`process.env.HTTPS_PROXY - ${process.env.HTTPS_PROXY }`);
  }

  // Setting up a global proxy for the API calls
  setGlobalProxy(isDebug);

  if (workflowApp && workflowApp.toLowerCase() === 'true') {
      await executeStaticScans(vid, vkey, appname, policy, teams, createprofile, gitRepositoryUrl, sandboxname, version, filepath, responseCode, createsandbox, failbuild, debug);
      return;
  }  

  if (debug)
    core.debug(`Getting Veracode Application for Policy Scan: ${appname}`)
  const veracodeApp = await getVeracodeApplicationForPolicyScan(vid, vkey, appname, policy, teams, createprofile, gitRepositoryUrl, debug);
  if (veracodeApp.appId === -1) {
    core.setFailed(`Veracode application profile Not Found. Please create a profile on Veracode Platform, \
      or set "createprofile" to "true" in the pipeline configuration to automatically create profile.`);
    return;
  }
  core.info(`Veracode App Id: ${veracodeApp.appId}`);
  core.info(`Veracode App Guid: ${veracodeApp.appGuid}`);

  const jarName = await downloadJar();

  let buildId;
  let sandboxID;
  let sandboxGUID;
  const mylaunchDate = new Date();
  try {
    if (sandboxname !== ''){
      core.info(`Running a Sandbox Scan: '${sandboxname}' on applicaiton: '${appname}'`);
      const sandboxes = await getVeracodeSandboxIDFromProfile(vid, vkey, veracodeApp.appGuid, debug);

      core.info('Finding Sandbox ID & GUID');
      if (!sandboxes || !sandboxes.page) {
        throw new Error(`Unable to retrieve sandboxes for application '${appname}'. Response: ${JSON.stringify(sandboxes)}`);
      }
      if (sandboxes.page.total_elements !== 0) {
        for (let i = 0; i < sandboxes._embedded.sandboxes.length; i++){
          if (sandboxes._embedded.sandboxes[i].name.toLowerCase() === sandboxname.toLowerCase()){
            sandboxID = sandboxes._embedded.sandboxes[i].id;
            sandboxGUID = sandboxes._embedded.sandboxes[i].guid
          }
          else {
            core.info(`Not the sandbox (${sandboxes._embedded.sandboxes[i].name}) we are looking for (${sandboxname})`);
          }
        }
      }
      if ( sandboxID == undefined && createsandbox == 'true'){
        if (debug)
          core.debug(`Sandbox Not Found. Creating Sandbox: ${sandboxname}`);
        //create sandbox
        const createSandboxResponse = await createSandboxRequest(vid, vkey, veracodeApp.appGuid, sandboxname, debug);
        core.info(`Veracode Sandbox Created: ${createSandboxResponse.name} / ${createSandboxResponse.guid}`);
        sandboxID = createSandboxResponse.id;
        sandboxGUID = createSandboxResponse.guid;
        buildId = await createSandboxBuild(vid, vkey, jarName, veracodeApp.appId, version, deleteincompletescan, sandboxID, debug);
        core.info(`Veracode Sandbox Scan Created, Build Id: ${buildId}`);
      }
      else if ( sandboxID == undefined && createsandbox == 'false'){
        core.setFailed(`Sandbox Not Found. Please create a sandbox on Veracode Platform, \
        or set "createsandbox" to "true" in the pipeline configuration to automatically create sandbox.`);
        return;
      }
      else{
        core.info(`Sandbox Found: ${sandboxID} - ${sandboxGUID}`);
        buildId = await createSandboxBuild(vid, vkey, jarName, veracodeApp.appId, version, deleteincompletescan, sandboxID, debug);
        core.info(`Veracode Sandbox Scan Created, Build Id: ${buildId}`);
      }
    }
    else{
      core.info(`Running a Policy Scan: ${appname}`);
      buildId = await createBuild(vid, vkey, jarName, veracodeApp.appId, version, deleteincompletescan, debug);
      core.info(`Veracode Policy Scan Created, Build Id: ${buildId}`);
    }
  } catch (error) {
    if (debug && error && error.stack)
      core.debug(error.stack);
    core.setFailed(`Failed to create Veracode Scan: ${error && error.message ? error.message : error}`);
    return;
  }

  const uploaded = await uploadFile(vid, vkey, jarName, veracodeApp.appId, filepath, sandboxID, debug);
  core.info(`Artifact(s) uploaded: ${uploaded}`);

  // return and exit the app if the duration of the run is more than scantimeout
  let endTime = new Date();
  if (scantimeout !== '') {
    const startTime = new Date();
    endTime = new Date(startTime.getTime() + scantimeout * 1000 * 60);
  }

  core.info(`scantimeout: ${scantimeout}`);
  core.info(`include: ${include}`)
  
  if (include === '' && uploaded > 0) {
    const autoScan = true;
    await beginPreScan(vid, vkey, jarName, veracodeApp.appId, autoScan, sandboxID, debug);
    if (scantimeout === '') {
      core.info('Static Scan Submitted, please check Veracode Platform for results');
      return;
    }
  } 
  else if (uploaded > 0)
  {
    const autoScan = false;
    const prescan = await beginPreScan(vid, vkey, jarName, veracodeApp.appId, autoScan, sandboxID, debug);
    core.info(`Pre-Scan Submitted: ${prescan}`);
    while (true) {
      await sleep(appConfig().pollingInterval);
      core.info('Checking for Pre-Scan Results...');
      if (await checkPrescanSuccess(vid, vkey, jarName, veracodeApp.appId, sandboxID)) {
        core.info('Pre-Scan Success!');
        break;
      }
      if (scantimeout !== '' && endTime < new Date()) {
        if (failbuild.toLowerCase() === 'true')
          core.setFailed(`Veracode Policy Scan Exited: Scan Timeout Exceeded`);
        else
          core.info(`Veracode Policy Scan Exited: Scan Timeout Exceeded`)
        return;
      }
    }

    const moduleIds = await getModules(vid, vkey, jarName, veracodeApp.appId, include, sandboxID, debug);
    core.info(`Modules to Scan: ${moduleIds.toString()}`);
    const scan = await beginScan(vid, vkey, jarName, veracodeApp.appId, moduleIds.toString(), sandboxID, debug);
    core.info(`Scan Submitted: ${scan}`);
  }
  else 
  {
    console.log('No artifacts to upload');
  }

  core.info('Waiting for Scan Results...');
  let moduleSelectionStartTime = new Date();
  let moduleSelectionCount = 0;
  while (true) {
    await sleep(appConfig().pollingInterval);
    core.info('Checking Scan Results...');
    const statusUpdate = await getVeracodeApplicationScanStatus(vid, vkey, veracodeApp, buildId, sandboxID, sandboxGUID, jarName, mylaunchDate,isDebug);
    core.info(`Scan Status: ${JSON.stringify(statusUpdate)}`);
    if (statusUpdate.status === 'MODULE_SELECTION_REQUIRED' || statusUpdate.status === 'PRE-SCAN_SUCCESS') {
      moduleSelectionCount++;
      if (moduleSelectionCount === 1)
        moduleSelectionStartTime = new Date();
      if (new Date() - moduleSelectionStartTime > appConfig().moduleSelectionTimeout) {
        core.setFailed('Veracode Policy Scan Exited: Module Selection Timeout Exceeded. ' +
          'Please review the scan on Veracode Platform.' + 
          `https://analysiscenter.veracode.com/auth/index.jsp#HomeAppProfile:${veracodeApp.oid}:${veracodeApp.appId}`);
        responseCode = SCAN_TIME_OUT;
        return responseCode;
      }
    }
    if ((statusUpdate.status === 'PUBLISHED' || statusUpdate.status == 'RESULTS_READY')) {
      const scanDate = statusUpdate.scanUpdateDate ? new Date(statusUpdate.scanUpdateDate) : null;
      const policyScanDate = statusUpdate.lastPolicyScanData ? new Date(statusUpdate.lastPolicyScanData) : null;
      if (debug) {
        core.debug(`Scan date: ${scanDate}, Policy scan date: ${policyScanDate}`);
      }
      if (!scanDate || !policyScanDate || scanDate.getTime() < policyScanDate.getTime()) {
        const passFailStatus = statusUpdate.passFail ? statusUpdate.passFail.replace(/ /g,"_").toUpperCase() : '';
        if ((passFailStatus === 'DID_NOT_PASS' || passFailStatus === 'CONDITIONAL_PASS') && failbuild.toLowerCase() === 'true'){
          core.setFailed('Policy Violation: Veracode Policy Scan Failed');
          responseCode = POLICY_EVALUATION_FAILED;
        }
        else
          core.info(`Policy Evaluation: ${statusUpdate.passFail}`)
        break;
      } else {
        core.info(`Policy Evaluation: ${statusUpdate.passFail}`)
      }
    }
    
    if (endTime < new Date()) {
      core.setFailed(`Veracode Policy Scan Exited: Scan Timeout Exceeded`);
      responseCode = SCAN_TIME_OUT;
      return responseCode;
    }
  }

  await getVeracodeApplicationFindings(vid, vkey, veracodeApp, buildId, sandboxID, sandboxGUID, platformType, isDebug);
  return responseCode;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

run();