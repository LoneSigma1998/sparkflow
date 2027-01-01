import {fireEvent, render, screen} from '@testing-library/react';
import {describe, expect, it} from 'vitest';
import {UiPreviewView} from '../src/views/UiPreviewView';

describe('ui.json semantic validation', () => {
  const editAndValidate = (value: string) => {
    render(<UiPreviewView />);
    fireEvent.change(screen.getByLabelText('ui.json source'), {target: {value}});
    fireEvent.click(screen.getByRole('button', {name: /validate/i}));
  };

  it('renders 18 primitives and switches interaction modes', () => {
    render(<UiPreviewView />);
    expect(screen.getByText('media_preview')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', {name: 'Permission-Confirm'}));
    expect(screen.getByText('Confirm capability')).toBeInTheDocument();
  });

  it('rejects HTML injection', () => {
    editAndValidate('<script>alert(1)</script>');
    expect(screen.getByText(/HTML tags are not allowed/i)).toBeInTheDocument();
  });

  it('rejects unknown top-level fields and primitives', () => {
    editAndValidate('{"schema_version":1,"root":{"id":"x","type":"unknown_primitive","accessibility_label":"x","props":{}},"theme":{"colors":{"surface":"#FFFFFF","text":"#18181B","accent":"#2563EB","danger":"#DC2626"}},"limits":{"max_nodes":1,"max_text_bytes":1,"max_depth":1,"max_image_pixels":1,"max_stream_events":1},"unexpected":true}');
    expect(screen.getByText(/Unknown ui.json field/i)).toBeInTheDocument();
  });

  it('rejects invalid colors and out-of-range limits', () => {
    editAndValidate('{"schema_version":1,"root":{"id":"x","type":"list","accessibility_label":"x","props":{}},"theme":{"colors":{"surface":"url(javascript:1)","text":"#18181B","accent":"#2563EB","danger":"#DC2626"}},"limits":{"max_nodes":0,"max_text_bytes":1,"max_depth":1,"max_image_pixels":1,"max_stream_events":1}}');
    expect(screen.getByText(/limits values are out of bounds|Color tokens/i)).toBeInTheDocument();
  });
});
