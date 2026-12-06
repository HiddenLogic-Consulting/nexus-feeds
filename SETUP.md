# Setting up the Nexus feeds repository (about 15 minutes)

You need: your GitHub account (HiddenLogic-Consulting) with two-factor sign-in turned on, and this folder unzipped.

## 1. Create the repository
1. Sign in at github.com. Top right, click **+** and choose **New repository**.
2. Owner: **HiddenLogic-Consulting**. Repository name: **nexus-feeds**, all lower case (the tool looks for exactly this spelling).
3. Description (optional): Public threat data feeds for Nexus Attack Intelligence.
4. Choose **Public**. Leave "Add a README", .gitignore and licence **unticked**.
5. Click **Create repository**.

## 2. Upload the files
1. On the new repository's page, click the link **uploading an existing file**.
2. Drag in the **contents** of the unzipped folder: `README.md`, `SETUP.md`, and the `scripts`, `feeds` and `.github` folders.
   - The `.github` folder is hidden on a Mac. In Finder press **Cmd + Shift + .** (full stop) to show it.
   - If the browser won't take folders, see "If uploading folders doesn't work" below.
3. Check the list shows `.github/workflows/feeds.yml`, `scripts/build_feeds.py` and `feeds/.gitkeep`.
4. At the bottom, click **Commit changes**.

## 3. Let the job save its results
1. In the repository, click **Settings** (top menu), then on the left **Actions** > **General**.
2. Under **Workflow permissions**, choose **Read and write permissions**. Click **Save**.
   (The job needs this to save the feed files back into the repository. It can't touch anything else.)

## 4. Run it for the first time
1. Click **Actions** (top menu). If GitHub asks, click **I understand my workflows, go ahead and enable them**.
2. Click **Update feeds** on the left, then **Run workflow** > **Run workflow**.
3. After a few minutes it should show a green tick. Open the `feeds` folder in the repository: you should see `kev.json`, `epss.json`, `exploits.json`, `kmap.json`, `sigma.json`, `advisories.json`, `attack-ids.json` and `manifest.json`. The advisories history builds up over the first few runs (up to 60 new advisories are read each run).
4. From now on it runs by itself every 6 hours.

## 5. Turn on Live data in the tool
Open Nexus, and at the top right set **Live data** to **On**. The date next to it should be today's or yesterday's.

## If something goes wrong
- **Red cross in Actions:** click the run, then the failed step, and send a screenshot of the message.
- **"Permission denied" when saving:** step 3 wasn't saved.
- **Live data shows ⚠:** hover over it for the reason.
- **GitHub emails that the schedule was disabled:** GitHub pauses scheduled jobs in a repository with no activity for 60 days. Go to Actions > Update feeds and click **Enable workflow**. (The job's own updates normally count as activity, so this shouldn't happen.)

## If uploading folders doesn't work
Create each file by hand instead: on the repository page click **Add file** > **Create new file**, type the full name including folders
(for example `.github/workflows/feeds.yml` — typing the `/` creates the folder), paste the file's contents, and click **Commit changes**.
Do this for `.github/workflows/feeds.yml`, `scripts/build_feeds.py`, `feeds/.gitkeep` (leave it empty) and `README.md`.
