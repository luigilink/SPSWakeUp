-- Pandoc filter of build-offline-docs.sh: Page, Page#anchor -> Page.html (Home -> index.html).
-- A link to an unknown wiki page stops the build.

local wiki_dir = os.getenv("WIKI_DIR") or "wiki"

local function file_exists(path)
  local f = io.open(path, "r")
  if f then f:close() return true end
  return false
end

function Link(el)
  local target = el.target

  if target:sub(1, 1) == "#" or target:match("^[%a][%w+.-]*:") then
    return nil
  end

  local page, anchor = target:match("^([^#]*)(#?.*)$")
  page = page:gsub("^%./", ""):gsub("%.md$", "")

  if page == "" or page:find("/", 1, true) then
    io.stderr:write("offline-docs: unsupported link target '" .. target .. "'\n")
    error("unsupported link target: " .. target)
  end

  if not file_exists(wiki_dir .. "/" .. page .. ".md") then
    io.stderr:write("offline-docs: link to unknown wiki page '" .. target .. "'\n")
    error("link to unknown wiki page: " .. target)
  end

  if page == "Home" then page = "index" end
  el.target = page .. ".html" .. anchor
  return el
end
