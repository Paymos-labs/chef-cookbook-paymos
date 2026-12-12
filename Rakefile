# frozen_string_literal: true

require "open3"
require "rake/testtask"

Rake::TestTask.new(:test) do |task|
  task.libs.push("libraries", "test/unit")
  task.test_files = FileList["test/unit/test_*.rb"]
  task.verbose = true
  task.warning = true
end

desc "Check Ruby syntax (ruby -wc) across all cookbook .rb files"
task :syntax do
  rb_files = FileList[
    "metadata.rb",
    "Rakefile",
    "Gemfile",
    "attributes/**/*.rb",
    "libraries/**/*.rb",
    "recipes/**/*.rb",
    "resources/**/*.rb",
    "test/**/*.rb"
  ].sort

  abort("No Ruby files found to check") if rb_files.empty?

  failures = []
  rb_files.each do |path|
    stdout, stderr, status = Open3.capture3(RbConfig.ruby, "-wc", path)
    if !status.success? || !stderr.empty?
      failures << "#{path}: #{(stderr + stdout).strip}"
    end
  end

  unless failures.empty?
    warn "Ruby syntax/warning check failed:"
    failures.each { |msg| warn "  - #{msg}" }
    abort
  end

  puts "Syntax OK (#{rb_files.length} Ruby files checked with ruby -wc)"
end

task default: %i[syntax test]
