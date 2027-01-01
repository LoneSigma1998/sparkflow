import {fireEvent, render, screen} from '@testing-library/react';
import {describe, expect, it} from 'vitest';
import {UiPreviewView} from '../src/views/UiPreviewView';

describe('ui.json preview', () => {
  it('renders primitives and switches mode', () => {
    render(<UiPreviewView />);
    expect(screen.getByText('ui.json preview')).toBeInTheDocument();
    expect(screen.getByText('media_preview')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', {name: 'Permission-Confirm'}));
    expect(screen.getByText('Confirm capability')).toBeInTheDocument();
  });
});
